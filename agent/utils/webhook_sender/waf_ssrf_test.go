package webhook_sender

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/3panel-dev/3panel/agent/constant"
)

// 本文件的用例会临时替换包级注入点 wafResolver / wafIPAllowed，因此统一
// 不加 t.Parallel()，靠 t.Cleanup 在每个用例结束时恢复默认策略。

// staticWAFResolver 把任意主机名解析成固定 IP，模拟 DNS 结果，让「域名解析
// 到危险/合法地址」可在无真实 DNS、无可达网络的情况下测试。
type staticWAFResolver struct {
	ips []net.IP
}

func (r staticWAFResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	out := make([]net.IPAddr, 0, len(r.ips))
	for _, ip := range r.ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func withWAFResolver(t *testing.T, ips ...string) {
	t.Helper()
	old := wafResolver
	parsed := make([]net.IP, 0, len(ips))
	for _, s := range ips {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("测试用 IP 非法: %q", s)
		}
		parsed = append(parsed, ip)
	}
	wafResolver = staticWAFResolver{ips: parsed}
	t.Cleanup(func() { wafResolver = old })
}

// allowWAFTestLoopback 临时放行环回地址，使 httptest（监听 127.0.0.1）能通过
// 准备阶段。线上策略仍拒绝环回，这里只用于本地服务端到端测试。
func allowWAFTestLoopback(t *testing.T) {
	t.Helper()
	old := wafIPAllowed
	wafIPAllowed = func(net.IP) bool { return true }
	t.Cleanup(func() { wafIPAllowed = old })
}

// dialToWAFTestServer 返回一个 Transport，其 DialContext 忽略目标地址、一律
// 连到本地测试服务；用于模拟「目标解析到公网/RFC1918 地址」时把连接重定向
// 到 httptest，从而不必真的访问那个地址。
func dialToWAFTestServer(addr string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
}

func wafTestPayload(t *testing.T) any {
	t.Helper()
	payload, err := BuildWebhookPayload(constant.Custom, "title", "text", "")
	if err != nil {
		t.Fatalf("build payload: %v", err)
	}
	return payload
}

// 真实策略下的 IP 白名单：拒绝环回/链路本地(含云元数据)/0段/多播/保留段，
// 放行公网与 RFC1918/ULA（内网自建服务不被误伤）。
func TestWAFAllowedIPPolicy(t *testing.T) {
	cases := []struct {
		ip    string
		allow bool
	}{
		// 拒绝
		{"127.0.0.1", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"169.254.169.254", false}, // 云元数据
		{"169.254.1.1", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false}, // 0.0.0.0/8
		{"224.0.0.1", false},
		{"239.255.255.250", false},
		{"::", false},
		{"fe80::1", false},
		{"100.64.0.1", false}, // CGNAT
		{"192.0.2.1", false},  // 文档段
		{"203.0.113.1", false},
		{"240.0.0.1", false},
		{"2001:db8::1", false},
		{"2002:7f00:1::", false},   // 6to4 内嵌 127.0.0.1
		{"64:ff9b::7f00:1", false}, // NAT64 内嵌 127.0.0.1
		{"fd00:ec2::254", false},   // AWS IMDSv6 元数据（落在 ULA 段内）
		// 允许
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"93.184.216.34", true},
		{"10.0.0.5", true},
		{"172.16.0.5", true},
		{"172.31.255.1", true},
		{"192.168.1.5", true},
		{"2606:4700::1111", true},
		{"fd00::1", true}, // ULA
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ip == nil {
				t.Fatalf("测试用 IP 非法: %q", tc.ip)
			}
			if got := wafAllowedIP(ip); got != tc.allow {
				t.Fatalf("wafAllowedIP(%s)=%v, want %v", tc.ip, got, tc.allow)
			}
		})
	}
}

// 非 http(s) scheme、userinfo、fragment 等在准备阶段即被拒。
func TestPrepareWAFClientRejectsNonHTTPSchemes(t *testing.T) {
	for _, raw := range []string{
		"file:///etc/passwd",
		"ftp://127.0.0.1/x",
		"gopher://127.0.0.1:70/_x",
		"dict://127.0.0.1:11211/stat",
		"javascript:alert(1)",
		"//127.0.0.1/x",                // 无 scheme
		"http://user:pass@127.0.0.1/x", // userinfo
		"http://127.0.0.1/x#frag",      // fragment
		"",
	} {
		if _, err := prepareWAFClient(context.Background(), raw, nil); !errors.Is(err, errWAFInvalidURL) {
			t.Errorf("URL %q 应被判为非法，实际 %v", raw, err)
		}
	}
}

// 防 DNS rebinding：域名本身无害，但解析到危险 IP 时必须拒绝。
func TestPrepareWAFClientRejectsBlockedResolvedIP(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "::1", "0.0.0.0", "224.0.0.1"} {
		t.Run(ip, func(t *testing.T) {
			withWAFResolver(t, ip)
			if _, err := prepareWAFClient(context.Background(), "http://webhook.example/hook", nil); !errors.Is(err, errWAFBlockedAddress) {
				t.Fatalf("域名解析到 %s 应被拒，实际 %v", ip, err)
			}
		})
	}
}

// 公网与 RFC1918 地址在真实策略下必须放行（不误伤内网自建服务），且 URL
// host 应被钉死成校验通过的 IP，而非原始域名。
func TestPrepareWAFClientAllowsPublicAndRFC1918(t *testing.T) {
	for _, ip := range []string{"8.8.8.8", "93.184.216.34", "192.168.1.5", "10.0.0.5", "172.16.0.5"} {
		t.Run(ip, func(t *testing.T) {
			withWAFResolver(t, ip)
			got, err := prepareWAFClient(context.Background(), "http://webhook.example/hook", nil)
			if err != nil {
				t.Fatalf("公网/RFC1918 地址不应被拒: %v", err)
			}
			if got.client == nil {
				t.Fatal("应返回可用 client")
			}
			if !strings.Contains(got.url, ip) {
				t.Fatalf("URL host 应被钉死为 %s，实际 %s", ip, got.url)
			}
		})
	}
}

func TestSendWebhookRejectsLoopbackURL(t *testing.T) {
	err := SendWithOptions(Options{Method: constant.Custom, URL: "http://127.0.0.1:9/hook"}, wafTestPayload(t), nil)
	if !errors.Is(err, errWAFBlockedAddress) {
		t.Fatalf("环回地址应被拒，实际 %v", err)
	}
}

func TestSendWebhookRejectsMetadataURL(t *testing.T) {
	err := SendWithOptions(Options{Method: constant.Custom, URL: "http://169.254.169.254/latest/meta-data/"}, wafTestPayload(t), nil)
	if !errors.Is(err, errWAFBlockedAddress) {
		t.Fatalf("云元数据地址应被拒，实际 %v", err)
	}
}

func TestSendWebhookRejectsNonHTTPScheme(t *testing.T) {
	err := SendWithOptions(Options{Method: constant.Custom, URL: "gopher://127.0.0.1:70/_x"}, wafTestPayload(t), nil)
	if !errors.Is(err, errWAFInvalidURL) {
		t.Fatalf("非 http(s) 应被拒，实际 %v", err)
	}
}

// 跨主机 302 不得被跟随，否则会绕过前面的 IP 校验与钉死。
func TestSendWebhookRejectsCrossHostRedirect(t *testing.T) {
	allowWAFTestLoopback(t)
	var followHits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&followHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL+"/pwned")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	err := SendWithOptions(Options{Method: constant.Custom, URL: srv.URL}, wafTestPayload(t), nil)
	if err == nil {
		t.Fatal("跨主机 302 必须被拒绝")
	}
	if got := atomic.LoadInt32(&followHits); got != 0 {
		t.Fatalf("跳转被跟随了 %d 次，存在 SSRF 风险", got)
	}
}

// 超大响应体必须被限制，且响应原文不得进入 error。
func TestSendWebhookCapsResponseBody(t *testing.T) {
	allowWAFTestLoopback(t)
	huge := strings.Repeat("SECRET-", (MaxResponseBodyBytes/len("SECRET-"))+16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(huge))
	}))
	defer srv.Close()

	err := SendWithOptions(Options{Method: constant.Custom, URL: srv.URL}, wafTestPayload(t), nil)
	if err == nil {
		t.Fatal("超大响应体必须被限制")
	}
	if !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("应返回响应超限错误，实际 %q", err.Error())
	}
	if strings.Contains(err.Error(), "SECRET-") {
		t.Fatal("响应原文不应回显")
	}
}

// 上游 errcode/errmsg：保留 errcode 供自查，但 errmsg 原文（可能含 token、
// 内网拓扑）不得外泄到前端。
func TestSendWebhookNoProviderSecretLeak(t *testing.T) {
	allowWAFTestLoopback(t)
	const secret = "INTERNAL_TOKEN_9f8e7d"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":310000,"errmsg":"` + secret + ` backend 10.0.0.5:8080"}`))
	}))
	defer srv.Close()

	err := SendWithOptions(Options{Method: constant.DingTalk, URL: srv.URL}, wafTestPayload(t), nil)
	if err == nil {
		t.Fatal("errcode!=0 应返回错误")
	}
	if !strings.Contains(err.Error(), "310000") {
		t.Errorf("应保留 errcode 供自查，实际 %q", err.Error())
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "10.0.0.5") {
		t.Errorf("上游 errmsg 原文/内网信息不应外泄，实际 %q", err.Error())
	}
}

func TestSendWebhookNoFeishuSecretLeak(t *testing.T) {
	allowWAFTestLoopback(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail / secret=SECabc"}`))
	}))
	defer srv.Close()

	err := SendWithOptions(Options{Method: constant.FeiShu, URL: srv.URL}, wafTestPayload(t), nil)
	if err == nil {
		t.Fatal("code!=0 应返回错误")
	}
	if !strings.Contains(err.Error(), "19021") {
		t.Errorf("应保留 code 供自查，实际 %q", err.Error())
	}
	if strings.Contains(err.Error(), "sign match fail") || strings.Contains(err.Error(), "SECabc") {
		t.Errorf("飞书 msg 原文不应外泄，实际 %q", err.Error())
	}
}

// 公网 https 目标：用「公网域名 + fake resolver 解析成公网 IP」模拟，真实
// 策略应放行；连接经注入 transport 重定向到本地 httptest TLS 服务，验证
// https + 加签/返回码整条链路可用。
func TestSendWebhookPublicHTTPSSuccess(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	withWAFResolver(t, "93.184.216.34")
	transport := dialToWAFTestServer(srv.Listener.Addr().String())
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // 仅测试：httptest 自签证书

	err := SendWithOptions(
		Options{Method: constant.DingTalk, URL: "https://public.example.com/hook"},
		wafTestPayload(t), transport,
	)
	if err != nil {
		t.Fatalf("公网 https webhook 应可用，实际 %v", err)
	}
}

// 内网 RFC1918 目标：域名解析到私网地址，真实策略必须放行（不误伤已有
// 部署）；连接同样重定向到本地 httptest 验证端到端可用。
func TestSendWebhookRFC1918Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer srv.Close()

	withWAFResolver(t, "192.168.10.20")
	transport := dialToWAFTestServer(srv.Listener.Addr().String())
	err := SendWithOptions(
		Options{Method: constant.DingTalk, URL: "http://alert.internal/hook"},
		wafTestPayload(t), transport,
	)
	if err != nil {
		t.Fatalf("内网 RFC1918 webhook 应可用（不能被误伤），实际 %v", err)
	}
}

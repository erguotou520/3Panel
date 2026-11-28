package webhook_sender

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// 本文件为老路径 SendWithOptions / sendWebhookRequest 补齐 SSRF 防护。
//
// 没有直接委托给同包的 Execute（方案 b），原因有二：
//  1. Execute 的 publicWebhookIP 明确拒绝 RFC1918 私网，而 WAF webhook 指向
//     内网自建告警/工单服务是已有的正当部署，一刀切会误伤；
//  2. Execute 只按 preset 校验响应，没有钉钉加签、关键词正文、以及
//     钉钉/企微 errcode、飞书 code 的返回码解析能力。
// 因此采用方案 (a)：在老路径内自建同等强度的校验，并复用本包已有的
// resolveAddresses / pinnedHost / blockedWebhookPrefixes / 超时与响应体上限常量。

// ---- 测试注入点 ----
// 生产环境保持默认值；单测替换它们以便用 httptest 在环回地址上验证整条
// 链路，而不放宽线上策略。沿用本包 loadWebhookSystemCertPool 的既有做法。
// 相关用例一律不并行执行，靠 t.Cleanup 在用例结束时恢复默认。

// wafResolver 解析目标主机名。nil 表示使用 net.DefaultResolver。
// 单测注入固定结果，可模拟「域名解析到某个 IP」而无需真实 DNS / 可达网络。
var wafResolver IPResolver

// wafIPAllowed 判断解析出的 IP 是否允许连接，默认走 wafAllowedIP。
// httptest 监听 127.0.0.1，而线上策略拒绝环回，测试里会临时放行。
var wafIPAllowed = wafAllowedIP

var (
	errWAFInvalidURL     = errors.New("invalid webhook request URL")
	errWAFResolveFailed  = errors.New("resolve webhook URL failed")
	errWAFBlockedAddress = errors.New("webhook URL resolved to a blocked address")
)

// wafAllowedIP 是 WAF 老路径专用的目标地址策略。
//
// 与 Execute 的 publicWebhookIP（只允许公网、拒绝一切私网）不同，这里刻意
// 放行 RFC1918(10/8、172.16/12、192.168/16) 与 IPv6 ULA：把 webhook 指向
// 内网自建服务是正当部署，不能误伤。其余高风险地址一律拒绝：
//   - 环回 127/8、::1
//   - 链路本地 169.254/16（尤其 169.254.169.254 云元数据）、fe80::/10
//   - 0.0.0.0/8、未指定地址、多播
//   - CGNAT / 保留 / 文档 / 基准 / 特殊地址段（blockedWebhookPrefixes）
//
// netip 前缀校验还堵住 IPv6 过渡机制的「内嵌 IPv4」绕过：6to4(2002::/16)、
// Teredo(2001::/32) 能把环回/私网 IPv4 藏进 IPv6；well-known NAT64
// (64:ff9b::/96) 同理，需先展开成 IPv4 再递归校验。
func wafAllowedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if wellKnownNAT64Prefix.Contains(addr) {
		v6 := addr.As16()
		return wafAllowedIP(net.IPv4(v6[12], v6[13], v6[14], v6[15]))
	}
	for _, prefix := range blockedWebhookPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// wafPrepared 是准备阶段的结果。URL 的 host 已被替换为校验通过的 IP（钉死），
// 而 Host 头与 TLS SNI 仍使用原始域名，保证虚拟主机路由与证书校验不受影响。
type wafPrepared struct {
	client     *http.Client
	url        string
	hostHeader string
}

// prepareWAFClient 在真正发请求之前完成全部 SSRF 校验，并构建 IP 钉死的 client。
func prepareWAFClient(ctx context.Context, rawURL string, base *http.Transport) (wafPrepared, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return wafPrepared{}, errWAFInvalidURL
	}
	// 仅 http/https：挡掉 file/gopher/dict/ftp 等 SSRF 常见利用协议。
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return wafPrepared{}, errWAFInvalidURL
	}
	// userinfo 会造成 http://expected@evil 的认知混淆；fragment 无意义。
	if parsed.User != nil || parsed.Fragment != "" {
		return wafPrepared{}, errWAFInvalidURL
	}
	hostname := strings.TrimSuffix(parsed.Hostname(), ".")
	if hostname == "" || strings.Contains(hostname, "%") {
		return wafPrepared{}, errWAFInvalidURL
	}

	addresses, err := resolveAddresses(ctx, hostname, wafResolver)
	if err != nil || len(addresses) == 0 {
		return wafPrepared{}, errWAFResolveFailed
	}
	for _, address := range addresses {
		if !wafIPAllowed(address) {
			return wafPrepared{}, errWAFBlockedAddress
		}
	}

	originalHost := parsed.Host
	pinned := *parsed
	pinned.Host = pinnedHost(addresses[0], parsed.Port())

	client := &http.Client{
		Timeout:   RequestTimeout,
		Transport: wafPinnedTransport(base, addresses, hostname),
		// 一律不跟随跳转：跨主机/协议跳转会在校验之外重新选路，绕过钉死。
		// 3xx 交给调用方按状态码处理（视为失败）。
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return wafPrepared{client: client, url: pinned.String(), hostHeader: originalHost}, nil
}

// wafPinnedTransport 返回一个只连接已校验 IP 的 Transport（防 DNS rebinding）。
func wafPinnedTransport(base *http.Transport, addresses []net.IP, serverName string) *http.Transport {
	var t *http.Transport
	if base != nil {
		t = base.Clone()
	} else if d, ok := http.DefaultTransport.(*http.Transport); ok {
		t = d.Clone()
	} else {
		t = &http.Transport{}
	}
	// 禁用环境代理：代理会在钉死之前把请求另路转发，绕过 IP 校验。
	t.Proxy = nil
	// 统一走 DialContext + TLSClientConfig 的常规 TLS 流程，避免调用方注入的
	// DialTLS 回调绕过钉死。
	t.DialTLS = nil
	t.DialTLSContext = nil

	tlsConfig := &tls.Config{}
	if t.TLSClientConfig != nil {
		tlsConfig = t.TLSClientConfig.Clone()
	}
	tlsConfig.ServerName = serverName
	t.TLSClientConfig = tlsConfig

	baseDial := t.DialContext
	if baseDial == nil {
		baseDial = (&net.Dialer{}).DialContext
	}
	// 钉死：无论 URL/重定向最终给出什么 host，只连已校验通过的 addresses。
	t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, candidate := range addresses {
			conn, dialErr := baseDial(ctx, network, net.JoinHostPort(candidate.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return t
}

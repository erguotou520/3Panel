package lang

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/3panel-dev/3panel/agent/global"
	"github.com/sirupsen/logrus"
)

// fakeMMDBWithMarker 造一个「体积达标且尾部含 MaxMind marker」的假库，
// 用于走通校验/落盘路径（不是真的 mmdb，marker 校验只认字面量）。
func fakeMMDBWithMarker() []byte {
	data := make([]byte, geoIPMinBytes+4096)
	marker := append([]byte{0xab, 0xcd, 0xef}, []byte(mmdbMarker)...)
	copy(data[len(data)-len(marker):], marker)
	return data
}

// fakeMMDBWithoutMarker 体积达标但全是零，模拟被塞满的垃圾 / 错误响应。
func fakeMMDBWithoutMarker() []byte {
	return make([]byte, geoIPMinBytes+4096)
}

func leftoverTemps(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			out = append(out, e.Name())
		}
	}
	return out
}

// validateGeoIP：体积下限 / 上限 / marker 四个分支。
func TestValidateGeoIP(t *testing.T) {
	withMarker := append([]byte{0xab, 0xcd, 0xef}, []byte(mmdbMarker)...)
	cases := []struct {
		name    string
		size    int64
		tail    []byte
		wantErr bool
	}{
		{"valid", geoIPMinBytes + 1, withMarker, false},
		{"too small", geoIPMinBytes - 1, withMarker, true},
		{"exceeds limit", geoIPMaxBytes + 1, withMarker, true},
		{"marker missing", geoIPMinBytes + 1, []byte("no marker here"), true},
		{"empty tail", geoIPMinBytes + 1, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateGeoIP(c.size, c.tail)
			if (err != nil) != c.wantErr {
				t.Fatalf("validateGeoIP(%d, tail) err = %v, wantErr = %v", c.size, err, c.wantErr)
			}
		})
	}
}

// 合法内容：写入正式文件、权限 0644、无临时文件残留。
func TestSaveGeoIPTempValid(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "GeoIP.mmdb")
	content := fakeMMDBWithMarker()

	if err := saveGeoIPTemp(bytes.NewReader(content), target); err != nil {
		t.Fatalf("saveGeoIPTemp: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读回: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatalf("落盘内容与下载内容不一致（got %d bytes, want %d）", len(got), len(content))
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("权限 = %o, want 0644", fi.Mode().Perm())
	}
	if left := leftoverTemps(t, dir); len(left) != 0 {
		t.Fatalf("成功后残留临时文件: %v", left)
	}
}

// 校验失败（过小 / 无 marker）时：不 rename，旧文件保持，临时文件清理。
func TestSaveGeoIPTempRejectsBadContentKeepsOld(t *testing.T) {
	bad := map[string][]byte{
		"html error page": []byte("<html><body>404 Not Found</body></html>"),
		"no marker":       fakeMMDBWithoutMarker(),
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "GeoIP.mmdb")
			old := []byte("previous-working-geoip")
			if err := os.WriteFile(target, old, 0644); err != nil {
				t.Fatalf("预置旧文件: %v", err)
			}
			if err := saveGeoIPTemp(bytes.NewReader(data), target); err == nil {
				t.Fatal("坏内容应被拒绝")
			}
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatalf("读回旧文件: %v", err)
			}
			if !bytes.Equal(got, old) {
				t.Fatalf("坏下载把旧库顶掉了: got %q, want %q", got, old)
			}
			if left := leftoverTemps(t, dir); len(left) != 0 {
				t.Fatalf("失败后残留临时文件: %v", left)
			}
		})
	}
}

// 下载流中途失败：同样不能破坏旧文件，且要清掉半截临时文件。
func TestSaveGeoIPTempInterruptedKeepsOld(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "GeoIP.mmdb")
	old := []byte("previous-working-geoip")
	if err := os.WriteFile(target, old, 0644); err != nil {
		t.Fatalf("预置旧文件: %v", err)
	}
	interrupted := io.MultiReader(
		bytes.NewReader(make([]byte, 4096)),
		iotest.ErrReader(errors.New("connection reset")),
	)
	if err := saveGeoIPTemp(interrupted, target); err == nil {
		t.Fatal("下载中断应返回错误")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读回旧文件: %v", err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("下载中断把旧库顶掉了: got %q, want %q", got, old)
	}
	if left := leftoverTemps(t, dir); len(left) != 0 {
		t.Fatalf("中断后残留临时文件: %v", left)
	}
}

// 端到端（下载层）：非 200 / 校验失败的响应都不能替换旧文件，
// 合法响应才落盘。验证 ERR 路径与临时文件清理。
func TestDownloadValidatedGeoIP(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		body      []byte
		wantErr   bool
		wantNewDB bool
	}{
		{"valid 200", http.StatusOK, fakeMMDBWithMarker(), false, true},
		{"404", http.StatusNotFound, []byte("not found"), true, false},
		{"500", http.StatusInternalServerError, []byte("boom"), true, false},
		{"200 html error page", http.StatusOK, []byte("<html>error</html>"), true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write(c.body)
			}))
			defer server.Close()

			dir := t.TempDir()
			target := filepath.Join(dir, "GeoIP.mmdb")
			old := []byte("previous-working-geoip")
			if err := os.WriteFile(target, old, 0644); err != nil {
				t.Fatalf("预置旧文件: %v", err)
			}

			err := downloadValidatedGeoIP(server.URL, target, server.Client())
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, c.wantErr)
			}
			got, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatalf("读回: %v", readErr)
			}
			if c.wantNewDB {
				if !bytes.Equal(got, c.body) {
					t.Fatal("合法响应没有写入正式文件")
				}
			} else if !bytes.Equal(got, old) {
				t.Fatalf("失败响应改动了旧库: got %q, want %q", got, old)
			}
			if left := leftoverTemps(t, dir); len(left) != 0 {
				t.Fatalf("残留临时文件: %v", left)
			}
		})
	}
}

// downloadGeoFromRemote 的编排：失败要记 ERR 日志且保留旧文件，
// 成功要更新文件并记成功日志。替换 URL 与 logger 让它在本地闭环。
func TestDownloadGeoFromRemoteLogsAndKeepsOld(t *testing.T) {
	var status int
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer server.Close()

	oldURL := geoIPDownloadURL
	geoIPDownloadURL = func() string { return server.URL }
	t.Cleanup(func() { geoIPDownloadURL = oldURL })

	var logBuf bytes.Buffer
	oldLOG := global.LOG
	global.LOG = logrus.New()
	global.LOG.SetOutput(&logBuf)
	t.Cleanup(func() { global.LOG = oldLOG })

	dir := t.TempDir()
	target := filepath.Join(dir, "GeoIP.mmdb")
	old := []byte("previous-working-geoip")
	if err := os.WriteFile(target, old, 0644); err != nil {
		t.Fatalf("预置旧文件: %v", err)
	}

	// 失败路径
	status, body = http.StatusInternalServerError, []byte("boom")
	logBuf.Reset()
	downloadGeoFromRemote(target)
	if !strings.Contains(logBuf.String(), "failed") {
		t.Fatalf("失败未记 ERR 日志, log = %q", logBuf.String())
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, old) {
		t.Fatalf("失败后旧库被改动: got %q, want %q", got, old)
	}
	if left := leftoverTemps(t, dir); len(left) != 0 {
		t.Fatalf("失败后残留临时文件: %v", left)
	}

	// 成功路径
	status, body = http.StatusOK, fakeMMDBWithMarker()
	logBuf.Reset()
	downloadGeoFromRemote(target)
	if !strings.Contains(logBuf.String(), "successful") {
		t.Fatalf("成功未记日志, log = %q", logBuf.String())
	}
	got, _ = os.ReadFile(target)
	if !bytes.Equal(got, body) {
		t.Fatal("成功后没有写入新库")
	}
	if left := leftoverTemps(t, dir); len(left) != 0 {
		t.Fatalf("成功后残留临时文件: %v", left)
	}
}

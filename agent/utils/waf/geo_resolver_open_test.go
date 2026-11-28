package waf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 文件存在但损坏（能打开、不含 MaxMind metadata marker）：
// 必须记日志（含路径与错误），但仍返回 (nil, nil) 优雅降级，
// 不抛错、不让 WAF 启动失败。
func TestResolveCountryCIDRsCorruptMMDBLogsAndDegrades(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "GeoIP.mmdb")
	corrupt := []byte(strings.Repeat("not-a-maxmind-db ", 256))
	if err := os.WriteFile(path, corrupt, 0644); err != nil {
		t.Fatalf("写入损坏库: %v", err)
	}

	var logs []string
	old := logGeoResolveFailure
	logGeoResolveFailure = func(err error) { logs = append(logs, err.Error()) }
	t.Cleanup(func() { logGeoResolveFailure = old })

	got, err := ResolveCountryCIDRs(path, []string{"CN"}, true)
	if err != nil {
		t.Fatalf("损坏库不应抛错（不让 WAF 启动失败）, 实际 %v", err)
	}
	if got != nil {
		t.Fatalf("损坏库应返回 nil（由调用方标记 geo 不可用）, 实际 %v", got)
	}
	if len(logs) != 1 {
		t.Fatalf("应记录 1 条打开/解析失败日志, 实际 %d 条: %v", len(logs), logs)
	}
	if !strings.Contains(logs[0], path) {
		t.Fatalf("日志应含库路径 %q, 实际 %q", path, logs[0])
	}
}

// 文件根本不存在：正常降级（首次启动、库未下载），不应刷错误日志。
func TestResolveCountryCIDRsMissingMMDBNoLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.mmdb")

	var logs []string
	old := logGeoResolveFailure
	logGeoResolveFailure = func(err error) { logs = append(logs, err.Error()) }
	t.Cleanup(func() { logGeoResolveFailure = old })

	got, err := ResolveCountryCIDRs(path, []string{"CN"}, true)
	if err != nil {
		t.Fatalf("文件缺失不应报错, 实际 %v", err)
	}
	if got != nil {
		t.Fatalf("文件缺失应返回 nil, 实际 %v", got)
	}
	if len(logs) != 0 {
		t.Fatalf("库文件不存在是正常降级，不应打日志, 实际 %v", logs)
	}
}

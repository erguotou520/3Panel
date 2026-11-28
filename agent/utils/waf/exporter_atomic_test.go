package waf

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

// leftoverTempFiles 列出原子写遗留的临时文件。原子写成功或失败都必须清空，
// 否则 WAF 目录里会堆满半截文件，nginx worker 可能误加载。
func leftoverTempFiles(t *testing.T, dir string) []string {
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

// 正常写入：内容与权限都正确，且不残留临时文件。
// 覆盖写（已存在的文件）也必须换成 0644 的新 inode。
func TestAtomicWriteFileContentAndPerm(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")

	first := []byte(`{"global":{"ipListEnabled":true}}`)
	if err := atomicWriteFile(path, first, 0644); err != nil {
		t.Fatalf("首次写入: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读回: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("内容不符: got %q, want %q", got, first)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("权限 = %o, want 0644", fi.Mode().Perm())
	}
	if left := leftoverTempFiles(t, dir); len(left) != 0 {
		t.Fatalf("写入后残留临时文件: %v", left)
	}

	second := []byte(`{"global":{"ipListEnabled":false}}`)
	if err := atomicWriteFile(path, second, 0644); err != nil {
		t.Fatalf("覆盖写: %v", err)
	}
	got, err = os.ReadFile(path)
	if err != nil {
		t.Fatalf("读回(覆盖): %v", err)
	}
	if !bytes.Equal(got, second) {
		t.Fatalf("覆盖后内容不符: got %q, want %q", got, second)
	}
	fi, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat(覆盖): %v", err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("覆盖后权限 = %o, want 0644", fi.Mode().Perm())
	}
	if left := leftoverTempFiles(t, dir); len(left) != 0 {
		t.Fatalf("覆盖后残留临时文件: %v", left)
	}
}

// 模拟写盘中断：源读到一半返回错误（等价于磁盘写失败 / 进程被杀前只写了半截）。
// 此时 Rename 不该发生，目标文件必须仍是旧内容，临时文件必须被清理。
// atomicWriteFile 把 content 包成 bytes.Reader 后走的就是这条路径，
// 因此这里直接对共用的 atomicWriteReader 注入失败。
func TestAtomicWriteFileInterruptedKeepsTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "GeoIP.mmdb")
	old := []byte("old-valid-content")
	if err := os.WriteFile(path, old, 0644); err != nil {
		t.Fatalf("预置旧文件: %v", err)
	}

	interrupted := io.MultiReader(
		bytes.NewReader([]byte("half-written-new-content")),
		iotest.ErrReader(errors.New("simulated disk write failure")),
	)
	if err := atomicWriteReader(path, interrupted, 0644); err == nil {
		t.Fatal("写入中断应返回错误")
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读回旧文件: %v", err)
	}
	if !bytes.Equal(got, old) {
		t.Fatalf("写失败后目标被破坏: got %q, want %q", got, old)
	}
	if left := leftoverTempFiles(t, dir); len(left) != 0 {
		t.Fatalf("写失败后残留临时文件: %v", left)
	}
}

// deployLuaModules 已经改用原子写：部署出的 Lua 模块应是 0644 且目录无残留，
// 否则 nginx reload 时可能 require 到半截文件。
func TestDeployLuaModulesAtomicFile(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"a.lua": []byte("return 1"),
		"b.lua": []byte("return 2"),
	}
	if err := DeployLuaModules(files, dir); err != nil {
		t.Fatalf("DeployLuaModules: %v", err)
	}
	wafDir := HostWAFDir(dir)
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(wafDir, name))
		if err != nil {
			t.Fatalf("读 %s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s 内容不符: got %q, want %q", name, got, want)
		}
		fi, err := os.Stat(filepath.Join(wafDir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if fi.Mode().Perm() != 0644 {
			t.Fatalf("%s 权限 = %o, want 0644", name, fi.Mode().Perm())
		}
	}
	if left := leftoverTempFiles(t, wafDir); len(left) != 0 {
		t.Fatalf("部署后残留临时文件: %v", left)
	}
}

// ExportRules 也复用原子写：确认行为（内容/权限/无残留）没有被重构改坏。
func TestExportRulesAtomicFile(t *testing.T) {
	dir := t.TempDir()
	if err := ExportRules(nil, nil, nil, map[uint]bool{1: true}, dir, true); err != nil {
		t.Fatalf("ExportRules: %v", err)
	}
	wafDir := HostWAFDir(dir)
	path := filepath.Join(wafDir, "rules.json")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("rules.json 缺失: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat rules.json: %v", err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("rules.json 权限 = %o, want 0644", fi.Mode().Perm())
	}
	if left := leftoverTempFiles(t, wafDir); len(left) != 0 {
		t.Fatalf("导出后残留临时文件: %v", left)
	}
}

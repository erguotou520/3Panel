package files

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// 以下用例固化 FileOp 的 POSIX 落盘语义：mode 仅对「新建」文件生效，
// 已存在文件保留原权限。网站证书/私钥/htpasswd 等安全敏感保存路径
// 依赖该语义（先 CreateFileWithMode 0600 建文件，再 WriteFile 写内容）。

// 新建文件应使用调用方指定的 mode（默认 umask 022 下 0600 不受影响）。
func TestWriteFile_NewFileUsesMode(t *testing.T) {
	op := NewFileOp()
	dst := filepath.Join(t.TempDir(), "new.pem")

	if err := op.WriteFile(dst, bytes.NewBufferString("secret"), 0600); err != nil {
		t.Fatalf("WriteFile 新建文件失败: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("新建文件权限 = %o, 期望 0600", got)
	}
	content, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile 失败: %v", err)
	}
	if string(content) != "secret" {
		t.Fatalf("内容 = %q, 期望 %q", content, "secret")
	}
}

// 已存在文件再次 WriteFile：原权限必须保留（请求的 0600 不生效），内容截断重写。
func TestWriteFile_ExistingFileKeepsModeAndTruncates(t *testing.T) {
	op := NewFileOp()
	dst := filepath.Join(t.TempDir(), "existing.pem")
	if err := os.WriteFile(dst, []byte("old-long-content"), 0644); err != nil {
		t.Fatalf("准备旧文件失败: %v", err)
	}

	if err := op.WriteFile(dst, bytes.NewBufferString("new"), 0600); err != nil {
		t.Fatalf("WriteFile 覆盖失败: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got := info.Mode().Perm(); got != 0644 {
		t.Fatalf("已存在文件权限被改为 %o, 应保留 0644（mode 仅对新建文件生效）", got)
	}
	content, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile 失败: %v", err)
	}
	if string(content) != "new" {
		t.Fatalf("内容 = %q, 期望截断后为 %q", content, "new")
	}
}

// SaveFile 对不存在的父目录应自动创建，且创建的目录必须可进入（含 x 位），
// 否则 open 内层文件会 permission denied。内容需完整落盘。
func TestSaveFile_CreatesMissingParentDirs(t *testing.T) {
	op := NewFileOp()
	base := t.TempDir()
	dst := filepath.Join(base, "a", "b", "c.conf")

	if err := op.SaveFile(dst, "key=value", 0644); err != nil {
		t.Fatalf("SaveFile 失败（父目录不可进入？）: %v", err)
	}
	parent, err := os.Stat(filepath.Join(base, "a", "b"))
	if err != nil {
		t.Fatalf("父目录未自动创建: %v", err)
	}
	if parent.Mode().Perm()&0111 == 0 {
		t.Fatalf("父目录权限 %o 无 x 位，目录不可进入", parent.Mode().Perm())
	}
	content, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile 失败: %v", err)
	}
	if string(content) != "key=value" {
		t.Fatalf("内容 = %q, 期望 %q", content, "key=value")
	}
}

// 严格文件 mode（0600）自动补建的父目录：可进入，但不得放宽出组/其他的写权限。
func TestSaveFile_ParentCreatedFromStrictFileMode(t *testing.T) {
	op := NewFileOp()
	base := t.TempDir()
	dst := filepath.Join(base, "ssl", "privkey.pem")

	if err := op.SaveFile(dst, "KEY", 0600); err != nil {
		t.Fatalf("SaveFile 失败（父目录不可进入？）: %v", err)
	}
	parent, err := os.Stat(filepath.Join(base, "ssl"))
	if err != nil {
		t.Fatalf("父目录未自动创建: %v", err)
	}
	perm := parent.Mode().Perm()
	if perm&0111 == 0 {
		t.Fatalf("父目录权限 %o 无 x 位，目录不可进入", perm)
	}
	if perm&0022 != 0 {
		t.Fatalf("父目录权限 %o 放宽了组/其他写权限，严格模式意图丢失", perm)
	}
	file, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat 文件失败: %v", err)
	}
	if file.Mode().Perm() != 0600 {
		t.Fatalf("新建文件权限 = %o, 期望 0600", file.Mode().Perm())
	}
}

// SaveFile 对已存在的父目录不得改动其权限。
func TestSaveFile_ExistingParentDirUnchanged(t *testing.T) {
	op := NewFileOp()
	parent := filepath.Join(t.TempDir(), "secure")
	if err := os.Mkdir(parent, 0700); err != nil {
		t.Fatalf("建父目录失败: %v", err)
	}
	dst := filepath.Join(parent, "conf")

	if err := op.SaveFile(dst, "data", 0644); err != nil {
		t.Fatalf("SaveFile 失败: %v", err)
	}
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatalf("Stat 父目录失败: %v", err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("父目录权限被改为 %o, 应保留 0700", got)
	}
}

// SaveFileWithByte 内容完整落盘，空内容应产生空文件。
func TestSaveFileWithByte_RoundTrip(t *testing.T) {
	op := NewFileOp()
	dst := filepath.Join(t.TempDir(), "data.bin")

	payload := []byte{0x00, 0xff, 'x', '\n'}
	if err := op.SaveFileWithByte(dst, payload, 0600); err != nil {
		t.Fatalf("SaveFileWithByte 失败: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile 失败: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("内容不匹配: got %v, want %v", got, payload)
	}

	empty := filepath.Join(t.TempDir(), "empty.bin")
	if err := op.SaveFileWithByte(empty, nil, 0644); err != nil {
		t.Fatalf("SaveFileWithByte 空内容失败: %v", err)
	}
	got, err = os.ReadFile(empty)
	if err != nil {
		t.Fatalf("ReadFile 空文件失败: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("空内容应产生空文件, 实际 %d 字节", len(got))
	}
}

// CreateFileWithMode 新建文件使用指定 mode；对已存在文件不改动其权限。
func TestCreateFileWithMode_Semantics(t *testing.T) {
	op := NewFileOp()
	dst := filepath.Join(t.TempDir(), "f")

	if err := op.CreateFileWithMode(dst, 0640); err != nil {
		t.Fatalf("CreateFileWithMode 失败: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("新建文件权限 = %o, 期望 0640", got)
	}

	// 已存在文件重复调用不得改变权限
	if err := op.CreateFileWithMode(dst, 0600); err != nil {
		t.Fatalf("CreateFileWithMode 重复调用失败: %v", err)
	}
	info, err = os.Stat(dst)
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("已存在文件权限被改为 %o, 应保留 0640", got)
	}
}

package lang

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/3panel-dev/3panel/agent/global"
	"github.com/3panel-dev/3panel/agent/utils/cmd"
	"github.com/3panel-dev/3panel/agent/utils/files"
)

func Init() {
	go initLang()
}

func initLang() {
	fileOp := files.NewFileOp()
	geoPath := path.Join(global.CONF.Base.InstallDir, "3panel/geo/GeoIP.mmdb")
	isLangExist := fileOp.Stat("/usr/local/bin/lang/zh.sh")
	isGeoExist := fileOp.Stat(geoPath)
	if isLangExist && isGeoExist {
		return
	}
	upgradePath := path.Join(global.CONF.Base.InstallDir, "3panel/tmp/upgrade")
	tmpPath, err := loadRestorePath(upgradePath)
	upgradeDir := path.Join(upgradePath, tmpPath, "downloads")
	if err != nil || len(tmpPath) == 0 || !fileOp.Stat(upgradeDir) {
		if !isLangExist {
			downloadLangFromRemote(fileOp)
		}
		if !isGeoExist {
			downloadGeoFromRemote(geoPath)
		}
		return
	}

	files, _ := os.ReadDir(upgradeDir)
	if len(files) == 0 {
		tmpPath = "no such file"
	} else {
		for _, item := range files {
			if item.IsDir() && strings.HasPrefix(item.Name(), "3panel-") {
				tmpPath = path.Join(upgradePath, tmpPath, "downloads", item.Name())
				break
			}
		}
	}
	if tmpPath == "no such file" || !fileOp.Stat(tmpPath) {
		if !isLangExist {
			downloadLangFromRemote(fileOp)
		}
		if !isGeoExist {
			downloadGeoFromRemote(geoPath)
		}
		return
	}
	if !isLangExist {
		if !fileOp.Stat(path.Join(tmpPath, "lang")) {
			downloadLangFromRemote(fileOp)
			return
		}
		if err := cmd.NewCommandMgr().Run("cp", "-r", path.Join(tmpPath, "lang"), "/usr/local/bin/"); err != nil {
			global.LOG.Errorf("load lang from package failed, %v", err)
			return
		}
		global.LOG.Info("init lang successful")
	}
	if !isGeoExist {
		if !fileOp.Stat(path.Join(tmpPath, "GeoIP.mmdb")) {
			downloadGeoFromRemote(geoPath)
			return
		}
		if err := os.MkdirAll(path.Dir(geoPath), os.ModePerm); err != nil {
			global.LOG.Errorf("load geo ip from package failed, %v", err)
			return
		}
		if err := cmd.NewCommandMgr().Run("cp", path.Join(tmpPath, "GeoIP.mmdb"), path.Dir(geoPath)+"/"); err != nil {
			global.LOG.Errorf("load geo ip from package failed, %v", err)
			return
		}
		global.LOG.Info("init geo ip successful")
	}
}

func loadRestorePath(upgradeDir string) (string, error) {
	if _, err := os.Stat(upgradeDir); err != nil && os.IsNotExist(err) {
		return "no such file", nil
	}
	files, err := os.ReadDir(upgradeDir)
	if err != nil {
		return "", err
	}
	var folders []string
	for _, file := range files {
		if file.IsDir() {
			folders = append(folders, file.Name())
		}
	}
	if len(folders) == 0 {
		return "no such file", nil
	}
	sort.Slice(folders, func(i, j int) bool {
		return folders[i] > folders[j]
	})
	return folders[0], nil
}

func downloadLangFromRemote(fileOp files.FileOp) {
	path := fmt.Sprintf("%s/language/lang.tar.gz", global.ResourceURL())
	if err := fileOp.DownloadFile(path, "/usr/local/bin/lang.tar.gz"); err != nil {
		global.LOG.Errorf("download lang.tar.gz failed, err: %v", err)
		return
	}
	if !fileOp.Stat("/usr/local/bin/lang.tar.gz") {
		global.LOG.Error("download lang.tar.gz failed, no such file")
		return
	}
	if err := cmd.NewCommandMgr().Run("tar", "zxvfC", "/usr/local/bin/lang.tar.gz", "/usr/local/bin/"); err != nil {
		global.LOG.Errorf("decompress lang.tar.gz failed, %v", err)
		return
	}
	_ = os.Remove("/usr/local/bin/lang.tar.gz")
	global.LOG.Info("download lang successful")
}

const (
	// geoIPMaxBytes 下载体积上限。io.LimitReader 多读 1 字节用来判断是否超限，
	// 防止错误页 / 被劫持的响应把磁盘撑爆。
	geoIPMaxBytes = 64 << 20 // 64 MiB
	// geoIPMinBytes 与 scripts/cf-appstore-sync/src/index.js 的 checkGeoIp
	// 保持一致：小于 1 MiB 的一定不是正常的 GeoLite2 库。
	geoIPMinBytes = 1 << 20
	// mmdbMarker 是 MaxMind DB metadata 段的分隔标记
	// （\xAB\xCD\xEFMaxMind.com）。下游脚本只校验字面量 "MaxMind.com"。
	mmdbMarker = "MaxMind.com"
	// mmdbMarkerTail 只扫文件末尾这段字节找 marker，与上游 checkGeoIp 一致。
	mmdbMarkerTail = 128 << 10
)

// geoIPDownloadURL 单独抽成变量：单测里替换成 httptest.Server 的地址，
// 避免真的去请求固定的资源站。
var geoIPDownloadURL = func() string {
	return fmt.Sprintf("%s/geo/GeoIP.mmdb", global.ResourceURL())
}

// downloadGeoFromRemote 下载 GeoIP.mmdb 到 targetPath。
// 全程写同目录临时文件，带大小上限 + MaxMind marker 校验，通过后才原子
// Rename；任何失败都删临时文件、保留旧文件，并记 ERR 日志。
// 不再走 fileOp.DownloadFile —— 那个方法用 io.Copy 无限制地直接覆盖正式文件。
func downloadGeoFromRemote(targetPath string) {
	client := &http.Client{Timeout: 5 * time.Minute}
	if err := downloadValidatedGeoIP(geoIPDownloadURL(), targetPath, client); err != nil {
		if global.LOG != nil {
			global.LOG.Errorf("download geo ip failed, err: %v", err)
		}
		return
	}
	if global.LOG != nil {
		global.LOG.Info("download geo ip successful")
	}
}

// downloadValidatedGeoIP 发起 GET 并把响应交给 saveGeoIPTemp 落盘。
// 网络层与盘上校验/替换分开，便于单测用 httptest 覆盖各类异常响应。
func downloadValidatedGeoIP(rawURL, targetPath string, client *http.Client) error {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		return fmt.Errorf("get %s: %w", rawURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected http status: %s", resp.Status)
	}
	return saveGeoIPTemp(resp.Body, targetPath)
}

// saveGeoIPTemp 把下载流写入 targetPath 同目录的临时文件（带大小上限），
// 校验通过后才原子 Rename 覆盖正式文件。任何失败都删除临时文件、
// 保留旧的 GeoIP.mmdb —— 不让一次坏下载把正在用的库顶掉。
func saveGeoIPTemp(src io.Reader, targetPath string) error {
	dir := path.Dir(targetPath)
	if err := os.MkdirAll(dir, os.ModePerm); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, "."+path.Base(targetPath)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // Rename 成功后文件已不存在，删除失败可忽略

	// 多读 1 字节，用来区分「正好等于上限」和「超过上限」。
	n, err := io.Copy(tmp, io.LimitReader(src, geoIPMaxBytes+1))
	if err != nil {
		tmp.Close()
		return fmt.Errorf("download: %w", err)
	}
	if err := tmp.Chmod(0644); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}

	// 取文件尾部窗口做 marker 校验，不必把整个文件读进内存。
	tailLen := int64(mmdbMarkerTail)
	if n < tailLen {
		tailLen = n
	}
	tail := make([]byte, int(tailLen))
	if tailLen > 0 {
		f, err := os.Open(tmpName)
		if err != nil {
			return fmt.Errorf("open temp for validation: %w", err)
		}
		_, readErr := f.ReadAt(tail, n-tailLen)
		closeErr := f.Close()
		if readErr != nil {
			return fmt.Errorf("read temp tail: %w", readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close temp: %w", closeErr)
		}
	}
	if err := validateGeoIP(n, tail); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// validateGeoIP 复刻上游 scripts/cf-appstore-sync 的 checkGeoIp：
// 体积落在 [1MiB, 64MiB]，且文件尾部含 MaxMind metadata marker。
// 单独做成纯函数便于单测覆盖各种伪造 / 截断的响应。
func validateGeoIP(size int64, tail []byte) error {
	if size < geoIPMinBytes {
		return fmt.Errorf("geoip implausibly small: %d bytes", size)
	}
	if size > geoIPMaxBytes {
		return fmt.Errorf("geoip exceeds %d bytes limit", geoIPMaxBytes)
	}
	if !bytes.Contains(tail, []byte(mmdbMarker)) {
		return fmt.Errorf("geoip MaxMind metadata marker not found")
	}
	return nil
}

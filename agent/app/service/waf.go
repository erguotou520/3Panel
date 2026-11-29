package service

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/3panel-dev/3panel/agent/app/dto/request"
	"github.com/3panel-dev/3panel/agent/app/model"
	"github.com/3panel-dev/3panel/agent/app/repo"
	"github.com/3panel-dev/3panel/agent/constant"
	"github.com/3panel-dev/3panel/agent/global"
	"github.com/3panel-dev/3panel/agent/utils/encrypt"
	"github.com/3panel-dev/3panel/agent/utils/files"
	"github.com/3panel-dev/3panel/agent/utils/geo"
	"github.com/3panel-dev/3panel/agent/utils/nginx"
	"github.com/3panel-dev/3panel/agent/utils/nginx/parser"
	wafutils "github.com/3panel-dev/3panel/agent/utils/waf"
	"github.com/3panel-dev/3panel/agent/utils/webhook_sender"
	"gorm.io/gorm"
)

type WAFService struct {
	syncRulesFn func() error
}

func NewIWAFService() IWAFService {
	return &WAFService{}
}

type IWAFService interface {
	SetWebsiteWAF(websiteID uint, enable bool) error
	ListRules(req request.WAFRuleSearch) ([]model.WAFRule, error)
	CreateRule(req request.WAFRuleCreate) error
	UpdateRule(req request.WAFRuleUpdate) error
	DeleteRule(id uint) error
	// ReorderRules 按目标顺序重排优先级（黑白名单拖动排序）。
	ReorderRules(req request.WAFRuleReorder) error
	ListIPGroups(websiteID uint) ([]model.WAFIPGroup, error)
	CreateIPGroup(req request.WAFIPGroupCreate) error
	UpdateIPGroup(req request.WAFIPGroupUpdate) error
	DeleteIPGroup(id uint) error
	GetGEOStatus() GEOStatus
	GetCCConfig(websiteID uint) (*model.WAFCCConfig, error)
	UpdateCCConfig(req request.WAFCCUpdate) error
	GetOption(websiteID uint) (*model.WAFOption, error)
	UpdateOption(req request.WAFOptionUpdate) error
	GetWebhookSetting() (map[string]interface{}, error)
	UpdateWebhookSetting(req request.WAFWebhookUpdate) error
	TestWebhook(req request.WAFWebhookUpdate) error
	SearchLogs(req request.WAFLogSearch) (int64, []model.WAFLog, error)
	StatLogs(req request.WAFLogSearch) (*WAFStats, error)
	ExportLogs(req request.WAFLogSearch) (string, []byte, error)
	AddRuleFromLog(logID uint, action string) error
	MarkFalsePositive(req request.WAFFalsePositiveOp) error
	CleanExpiredRules()
	CleanExpiredLogs()
	IngestLogs()
	SyncIPListIfDue()
	GetIPListStatus() (map[string]interface{}, error)
	UpdateIPListSetting(req model.WAFIPListSetting) error
	SyncIPList() (map[string]interface{}, error)
	ReportEvent(ev WAFReportEvent) error
	SyncReports()
}

// wafHostConfDir resolves the host website-data directory mounted at /www in
// the managed OpenResty container.
func wafHostConfDir() (string, error) {
	if global.Dir.DataDir == "" {
		return "", fmt.Errorf("3panel data directory is empty")
	}
	// 复用站点根目录解析，尊重用户配置的 WEBSITE_DIR。
	// 旧实现硬编码 DataDir/www：改过网站目录的部署里，Lua/rules.json 会被
	// 写到一个 OpenResty 根本没挂载的位置，WAF 静默失效且日志无线索。
	// GetWebSiteRootDir 读不到配置时自身回退到 DataDir/www，签名保持 (string, error)。
	return GetWebSiteRootDir(), nil
}

// ==================== 站点开关 ====================

// SetWebsiteWAF 开启/关闭站点 WAF：注入 nginx 指令 + 更新 DB + 同步名单产物
func (w WAFService) SetWebsiteWAF(websiteID uint, enable bool) error {
	var website model.Website
	var err error
	website, err = websiteRepo.GetFirst(repo.WithByID(websiteID))
	if err != nil {
		return err
	}
	// 首次开启时安装 Lua 入口；之后的启停只热更新 rules.json，避免因单站点
	// 状态变化 reload 整个 OpenResty。关闭时保留无操作的 access 入口。
	if enable {
		confDir, err := wafHostConfDir()
		if err != nil {
			return err
		}
		luaFiles, err := wafutils.LuaFiles()
		if err != nil {
			return err
		}
		if err := wafutils.DeployLuaModules(luaFiles, confDir); err != nil {
			return err
		}
		if err := wafEnsureHTTPConfig(); err != nil {
			return err
		}
		if err := wafInjectServer(&website, true); err != nil {
			return err
		}
	}
	previous := website.WafEnabled
	website.WafEnabled = enable
	if err := global.DB.Save(&website).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		website.WafEnabled = previous
		if rollbackErr := global.DB.Save(&website).Error; rollbackErr != nil {
			return fmt.Errorf("sync WAF data plane: %w; rollback website state: %v", err, rollbackErr)
		}
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

// wafSharedDicts WAF 使用的共享内存字典，按故障域拆分。
//
// 早期只声明一个 32m 的 waf_dict，CC 计数、日志队列、规则快照、探针全部塞在
// 一起：任意一侧把字典打满，另外两侧会同时失效（限流静默放行、日志静默丢失、
// 规则读不到）。拆成三个字典后，故障被限制在单个功能内，Lua 侧在各自字典
// 不可用时还有降级路径（见 cc.lua / waflog.lua）。
var wafSharedDicts = []struct {
	Name string
	Size string
}{
	{"waf_dict", "32m"},
	{"waf_cc_dict", "16m"},
	{"waf_log_dict", "16m"},
}

// wafEnsureHTTPConfig 确保 openresty nginx.conf 的 http 块声明 waf 共享内存字典（幂等）
//
// 这里刻意不注入 lua_package_path：镜像自带的 1pwaf/data/conf/waf.conf 已经声明过该
// 指令，同一 http 块里再来一条会让 nginx -t 以 "lua_package_path directive is
// duplicate" 失败，于是开启 WAF 直接报错。模块目录改由 entry.lua 依据自身路径拼进
// package.path，既避开冲突也不依赖 include 顺序。
func wafEnsureHTTPConfig() error {
	nginxInstall, err := getAppInstallByKey("openresty")
	if err != nil {
		return err
	}
	mainConfPath := path.Join(nginxInstall.GetPath(), "conf", "nginx.conf")
	content, err := os.ReadFile(mainConfPath)
	if err != nil {
		return err
	}
	rootConfig, err := parser.NewStringParser(string(content)).Parse()
	if err != nil {
		return err
	}
	httpBlock := rootConfig.FindHttp()
	if httpBlock == nil {
		return fmt.Errorf("http block not found in nginx.conf")
	}
	// 逐个补齐缺失的字典，已存在的保留运维自定义大小，不覆盖。
	existing := make(map[string]bool)
	for _, directive := range httpBlock.FindDirectives("lua_shared_dict") {
		params := directive.GetParameters()
		if len(params) > 0 {
			existing[params[0]] = true
		}
	}
	added := false
	for _, dict := range wafSharedDicts {
		if existing[dict.Name] {
			continue
		}
		httpBlock.UpdateDirective("lua_shared_dict", []string{dict.Name, dict.Size})
		added = true
	}
	if !added {
		return nil
	}
	rootConfig.FilePath = mainConfPath
	if err := nginx.WriteConfig(rootConfig, nginx.IndentedStyle); err != nil {
		return err
	}
	return nginxCheckAndReload(string(content), mainConfPath, nginxInstall.ContainerName)
}

// wafInjectServer 在站点 server 块注入/移除 WAF 指令
func wafInjectServer(website *model.Website, enable bool) error {
	nginxFull, err := getNginxFull(website)
	if err != nil {
		return err
	}
	config := nginxFull.SiteConfig
	serverBlock := config.Config.FindServers()[0]

	accessConf := fmt.Sprintf("%s/entry.lua", wafutils.WAFDir)
	legacyAccessConf := fmt.Sprintf("%s/access.lua", wafutils.WAFDir)
	rulesFile := fmt.Sprintf("%s/rules.json", wafutils.WAFDir)
	logFile := fmt.Sprintf("%s/waf_events.log", wafutils.WAFDir)
	if enable {
		hasAccess := false
		for _, directive := range serverBlock.FindDirectives("access_by_lua_file") {
			params := directive.GetParameters()
			if len(params) > 0 && params[0] == accessConf {
				hasAccess = true
				break
			}
		}
		requiredSets := map[string]bool{
			"$waf_site_id": false, "$waf_rules_path": false,
			"$waf_log_path": false, "$waf_challenge_secret": false,
		}
		for _, directive := range serverBlock.FindDirectives("set") {
			params := directive.GetParameters()
			if len(params) >= 2 {
				if _, required := requiredSets[params[0]]; required && params[1] != "" {
					requiredSets[params[0]] = true
				}
			}
		}
		complete := hasAccess
		for _, present := range requiredSets {
			complete = complete && present
		}
		if complete {
			return nil
		}
	}

	if enable {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return err
		}
		serverBlock.UpdateDirective("set", []string{"$waf_site_id", fmt.Sprintf("%d", website.ID)})
		serverBlock.UpdateDirective("set", []string{"$waf_rules_path", rulesFile})
		serverBlock.UpdateDirective("set", []string{"$waf_log_path", logFile})
		serverBlock.UpdateDirective("set", []string{"$waf_challenge_secret", base64.RawURLEncoding.EncodeToString(secret)})
		serverBlock.UpdateDirective("access_by_lua_file", []string{accessConf})
		serverBlock.RemoveDirective("access_by_lua_file", []string{legacyAccessConf})
	} else {
		serverBlock.RemoveDirective("access_by_lua_file", []string{accessConf})
		serverBlock.RemoveDirective("access_by_lua_file", []string{legacyAccessConf})
		serverBlock.RemoveDirective("set", []string{"$waf_site_id", fmt.Sprintf("%d", website.ID)})
		serverBlock.RemoveDirective("set", []string{"$waf_rules_path", rulesFile})
		serverBlock.RemoveDirective("set", []string{"$waf_log_path", logFile})
		serverBlock.RemoveDirective("set", []string{"$waf_challenge_secret"})
	}

	if err := nginx.WriteConfig(config.Config, nginx.IndentedStyle); err != nil {
		return err
	}
	return nginxCheckAndReload(config.OldContent, config.FilePath, nginxFull.Install.ContainerName)
}

// ==================== 名单 CRUD ====================

// SyncRules 导出名单 + CC 配置到数据面 rules.json
// refreshLuaModules 用二进制内置的 Lua 覆盖宿主机上的 WAF 模块。
//
// 只在 waf 目录已存在时写（即真的有站点开过 WAF），避免在从未启用的机器上
// 凭空建目录。失败不阻断规则同步：rules.json 新格式对旧 Lua 大多向后兼容，
// 而阻断会让「改一条 IP 规则」直接失败，影响面更大。
// luaReloadOnce 保证本进程确认过一次「数据面 Lua 与二进制一致」。
//
// 为什么需要：升级后 Lua 文件可能早已是最新版（上一次部署写过），
// changed 为 false，于是永远不 reload —— 而 OpenResty worker 里跑的
// 仍是升级前 require 进来的旧模块。进程启动后的第一轮同步无条件 reload 一次，
// 之后只在文件真的变化时 reload。
var luaReloadOnce sync.Once

func refreshLuaModules(confDir string) {
	dir := wafutils.HostWAFDir(confDir)
	if _, err := os.Stat(dir); err != nil {
		return
	}
	luaFiles, err := wafutils.LuaFiles()
	if err != nil {
		return
	}
	changed, err := wafutils.DeployLuaModulesIfChanged(luaFiles, confDir)
	if err != nil {
		// 不阻断规则同步：写盘失败（磁盘满/只读）时让用户仍能改规则，
		// 但必须留痕 —— 否则「改完规则没反应」会被当成规则引擎的锅。
		if global.LOG != nil {
			global.LOG.Errorf("[WAF] 刷新数据面 Lua 模块失败: %v", err)
		}
		return
	}
	first := false
	luaReloadOnce.Do(func() { first = true })
	if changed || first {
		reloadDataPlaneLua()
	}
}

// reloadDataPlaneLua 让 OpenResty 重新加载 Lua 模块。
//
// 为什么非要 reload：Lua 模块被 require 进 package.loaded 后就常驻在 worker
// 内存里，改文件不会自动生效 —— 只有重建 worker 才会重新读取。少了这一步，
// 「Lua 文件已更新」和「数据面跑的是新逻辑」是两件事。
func reloadDataPlaneLua() {
	install, err := getAppInstallByKey("openresty")
	if err != nil || install.ContainerName == "" {
		return
	}
	if err := opNginx(install.ContainerName, constant.NginxReload); err != nil && global.LOG != nil {
		global.LOG.Errorf("[WAF] reload openresty 失败: %v", err)
	}
}

// RefreshDataPlaneLua 供定时任务调用：把二进制内置的 Lua 推给数据面。
//
// 覆盖的是「升级后无人操作」这个场景：用户升级面板后可能只改一条 IP 规则，
// 甚至什么都不改，而数据面还在跑旧 Lua。每分钟检查一次（内容不变则零写入），
// 保证新版本的数据面逻辑在升级后一分钟内自动生效。
func RefreshDataPlaneLua() {
	confDir, err := wafHostConfDir()
	if err != nil {
		return
	}
	refreshLuaModules(confDir)
}

func (w WAFService) SyncRules() error {
	confDir, err := wafHostConfDir()
	if err != nil {
		return err
	}
	// 每次同步前把内置 Lua 模块刷一遍（幂等覆盖）。
	//
	// 为什么不能只在「首次开启 WAF」时部署：升级 agent 二进制后，已启用 WAF
	// 的站点不会重新走 SetWebsiteWAF(enable=true)，于是数据面继续跑**旧 Lua**，
	// 而 rules.json 已经是新格式 —— 新字段被老代码忽略、新规则类型被跳过，
	// 表现是「升了级但新功能不生效」，且日志里没有任何线索。
	refreshLuaModules(confDir)
	var rules []model.WAFRule
	if err := global.DB.Where("enabled = ?", true).Order("priority asc").Find(&rules).Error; err != nil {
		return err
	}
	// CC 不在 DB 层过滤 enabled：ExportRules 里本来就有 `!cc.Enabled` 判断。
	// 提前过滤会让「禁用」在数据面上表现成「记录不存在」，一旦规则被跳过就再也无法
	// 区分"显式关闭"与"未配置"，排查时看不到任何线索。
	var ccs []model.WAFCCConfig
	if err := global.DB.Find(&ccs).Error; err != nil {
		return err
	}
	var options []model.WAFOption
	if err := global.DB.Find(&options).Error; err != nil {
		return err
	}
	var websites []model.Website
	if err := global.DB.Select("id", "waf_enabled").Find(&websites).Error; err != nil {
		return err
	}
	enabledSites := make(map[uint]bool, len(websites))
	for _, website := range websites {
		enabledSites[website.ID] = website.WafEnabled
	}
	// 订阅黑名单开关随规则一起下发：数据面读到 false 就不再查名单。
	ipSetting := w.getIPListSetting()
	// IP 组也要随每次同步下发：规则本身不携带组内容，
	// 数据面按 match_value 里的组名去 rules.json 的 ip_groups 里查。
	var ipGroups []model.WAFIPGroup
	if err := global.DB.Find(&ipGroups).Error; err != nil {
		return err
	}
	// GeoIP.mmdb 的路径与 utils/geo 保持一致（DataDir/geo/GeoIP.mmdb）。
	// 文件不存在时 ResolveCountryCIDRs 返回 (nil, nil)，
	// 导出结果里 geo.available = false，前端会提示规则未生效。
	return wafutils.ExportRules(rules, ccs, options, enabledSites, confDir, ipSetting.Enabled,
		wafutils.ExportOptions{
			IPGroups: ipGroups,
			Geo:      wafutils.GeoExport{MMDBPath: filepath.Join(global.Dir.DataDir, "geo", "GeoIP.mmdb")},
		})
}

func (w WAFService) loadAllRules() []model.WAFRule {
	var rules []model.WAFRule
	_ = global.DB.Where("enabled = ?", true).Order("priority asc").Find(&rules).Error
	return rules
}

func (w WAFService) syncDataPlane() error {
	if w.syncRulesFn != nil {
		return w.syncRulesFn()
	}
	return w.SyncRules()
}

// ==================== CC 配置 ====================

// defaultCCLimit 是 CC 防护的默认请求数上限。
//
// 不能是 0：前端拿到 0 后用户只打开开关、不改上限就提交，而 0 在数据面
// 是「未配置」——开关显示打开、实际完全没有防护。给一个能直接生效的
// 合理默认值，用户只需要开开关。
const defaultCCLimit = 100

func (w WAFService) GetCCConfig(websiteID uint) (*model.WAFCCConfig, error) {
	var cc model.WAFCCConfig
	err := global.DB.Where("website_id = ?", websiteID).First(&cc).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return &model.WAFCCConfig{WebsiteID: websiteID, Limit: defaultCCLimit, Window: 60, Action: model.WAFActionDeny, Enabled: false}, nil
		}
		return nil, err
	}
	return &cc, nil
}

func (w WAFService) UpdateCCConfig(req request.WAFCCUpdate) error {
	// 开启 CC 却没有有效上限，等于「防护开着但没有阈值」：数据面会把
	// limit<=0 当成未配置而整条跳过，界面却显示已开启。这里直接拒绝，
	// 让用户看到明确错误，而不是保存成功后再去猜为什么没生效。
	// 关闭防护请把 enabled 置 false，不要靠把 limit 清零。
	if req.Enabled && req.Limit <= 0 {
		return fmt.Errorf("CC 上限必须大于 0")
	}
	var cc model.WAFCCConfig
	err := global.DB.Where("website_id = ?", req.WebsiteID).First(&cc).Error
	wasNew := errors.Is(err, gorm.ErrRecordNotFound)
	original := cc
	if err != nil {
		if !wasNew {
			return err
		}
		cc = model.WAFCCConfig{WebsiteID: req.WebsiteID}
	}
	cc.Limit = req.Limit
	cc.Window = req.Window
	cc.Action = req.Action
	cc.ByURI = req.ByURI
	// 开关完全由前端显式给出，不再从 Limit>0 派生。
	// 之前的 `req.Enabled && req.Limit > 0` 会把「打开开关但没填上限」
	// 静默降级成 enabled=false —— 保存返回成功，防护实际没开。
	cc.Enabled = req.Enabled
	if cc.Action == "" {
		cc.Action = model.WAFActionDeny
	}
	if cc.Window <= 0 {
		cc.Window = 60
	}
	if err := global.DB.Save(&cc).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		if wasNew {
			_ = global.DB.Delete(&cc).Error
		} else {
			_ = global.DB.Save(&original).Error
		}
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

func (w WAFService) ListRules(req request.WAFRuleSearch) ([]model.WAFRule, error) {
	var rules []model.WAFRule
	db := global.DB.Model(&model.WAFRule{})
	if req.Scope != "" {
		db = db.Where("scope = ?", req.Scope)
	}
	if req.WebsiteID > 0 {
		db = db.Where("scope = ? OR website_id = ?", model.WAFScopeGlobal, req.WebsiteID)
	}
	if req.Action != "" {
		db = db.Where("action = ?", req.Action)
	}
	err := db.Order("priority asc, id desc").Find(&rules).Error
	return rules, err
}

// parseCIDROrIP 接受裸 IP 或 CIDR，返回归一化后的字符串。
//
// 裸 IP 统一补成 /32 或 /128：这样下游（Lua 的 in_cidr、导出到
// rules.json 的格式）只需处理一种形态，不必到处判断有没有斜杠。
// IPv4-mapped 的 IPv6（::ffff:1.2.3.4）会先 Unmap 成 IPv4 ——
// 用户从 IPv4 网站复制地址时经常带上这层包装，不处理就匹配不上。
func parseCIDROrIP(v string) (string, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return "", err
		}
		// 拒绝主机位非零的前缀：1.2.3.4/24 在语义上等于 1.2.3.0/24，
		// 但严格来说它不是合法前缀。放过去会让用户以为两条规则不同，
		// 实际匹配范围完全一样。
		if p.Masked() != p {
			return "", fmt.Errorf("prefix %s has non-zero host bits (did you mean %s?)", v, p.Masked())
		}
		return p.String(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return "", err
	}
	a = a.Unmap()
	bits := 32
	if a.Is6() {
		bits = 128
	}
	return fmt.Sprintf("%s/%d", a.String(), bits), nil
}

// ipGroupNamePattern 限定组名为字母、数字、下划线、短横线。
//
// 不用 validator 的自定义 tag：那条路依赖 init/validator 的全局注册，
// 而真正该保证"组名合法"的地方是 service —— 这里的校验对所有
// 调用方都生效，不依赖调用链上恰好有人跑过校验。
var ipGroupNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validateIPGroupName(name string) error {
	if !ipGroupNamePattern.MatchString(name) {
		return fmt.Errorf(
			"invalid ip group name %q: only letters, digits, underscore and dash are allowed (1-64 chars)",
			name)
	}
	return nil
}

// validateRuleMatchValue 按 matchType 校验规则的 matchValue。
//
// 数据面对非法值不会报错，而是静默判定为「不命中」—— 用户保存时看到成功，
// 规则却永远不生效。这类静默失效在安全配置里比直接报错危险得多，因此在
// service 层（对所有调用方生效，不依赖 DTO tag）按类型做基础校验。
func validateRuleMatchValue(matchType, matchValue string) error {
	switch matchType {
	case "ip", "cidr":
		// 复用既有解析：接受裸 IP（含 IPv6 / IPv4-mapped）与 CIDR。
		// 只借它判断合法性，不拿归一化结果改写 matchValue —— 落库/导出格式保持原样。
		if _, err := parseCIDROrIP(matchValue); err != nil {
			return fmt.Errorf("invalid %s match value %q: %w", matchType, matchValue, err)
		}
	case "ip_group":
		if err := validateIPGroupName(matchValue); err != nil {
			return err
		}
		// 导出器只输出 enabled 的组；引用不存在或被禁用的组，数据面在
		// rules.json 里查不到键只能放行，规则等于没配（deny 静默失效、
		// allow 继续误伤正常流量）。校验条件必须与导出语义对齐。
		var count int64
		if err := global.DB.Model(&model.WAFIPGroup{}).Where("name = ? AND enabled = ?", matchValue, true).Count(&count).Error; err != nil {
			return fmt.Errorf("check ip group %q: %w", matchValue, err)
		}
		if count == 0 {
			return fmt.Errorf("ip group %q does not exist or is disabled", matchValue)
		}
	case "expr":
		return validateWAFExpr(matchValue)
	case "geo":
		return validateGeoCodes(matchValue)
	}
	// path / ua / referer / header / cookie / method 是自由文本，由 MatchOp 解释，不做格式校验。
	return nil
}

// wafForgeableMatchTypes 是客户端可以自由伪造的匹配维度。
//
// 把它们用在 allow 规则上等于把「伪造一个 User-Agent」变成通行证：攻击者
// 只要带上下载来的浏览器 UA 就命中白名单，后续语义检测全部跳过。deny/log
// 规则用这些维度没有问题（伪造只会增加被拦的概率），所以只限制 allow。
// method 同样由客户端决定（GET/POST 随意构造），且 allow 命中会跳过全部
// 检测，必须与 UA 一起禁掉。
var wafForgeableMatchTypes = map[string]bool{
	"ua":      true,
	"referer": true,
	"cookie":  true,
	"header":  true,
	"method":  true,
}

// expr 里同样可以引用这些变量。只按 matchType 拉黑名单的话，写一条
// `ua contains "Mozilla"` 的 allow + expr 规则就能把整个限制架空。
var wafExprForgeableVars = map[string]bool{
	"ua": true, "referer": true, "cookie": true, "method": true,
}

// wafExprWords 提取表达式里引号之外的 word，用于判断 allow + expr 是否
// 引用了客户端可伪造的变量。与 validateWAFExpr 的词法约定保持一致。
func wafExprWords(expr string) []string {
	var words []string
	for i := 0; i < len(expr); {
		c := expr[i]
		if c == '"' || c == '\'' {
			quote := c
			i++
			for i < len(expr) && expr[i] != quote {
				i++
			}
			if i < len(expr) {
				i++
			}
			continue
		}
		if isWAFExprWordByte(c) {
			j := i
			for j < len(expr) && isWAFExprWordByte(expr[j]) {
				j++
			}
			words = append(words, expr[i:j])
			i = j
			continue
		}
		i++
	}
	return words
}

// validateAllowMatchType 拒绝「allow + 客户端可伪造维度」的组合。
//
// 这是新建/改为 allow 时的硬约束；存量规则在 UpdateRule 里有豁免
// （保持原组合时仍可编辑其它字段），避免升级后老规则无法维护。
func validateAllowMatchType(action, matchType string) error {
	if action != model.WAFActionAllow || !wafForgeableMatchTypes[matchType] {
		return nil
	}
	return fmt.Errorf("allow rule cannot match %q: the client controls this value and can forge it to bypass all detection; use ip, cidr, ip_group, geo or path instead", matchType)
}

// validateAllowRule 在维度黑名单之外，额外拦截 allow + expr 里的可伪造变量。
// 误报加白内部生成的 expr（只含 ip / path）不受影响。
func validateAllowRule(action, matchType, matchValue string) error {
	if err := validateAllowMatchType(action, matchType); err != nil {
		return err
	}
	if action == model.WAFActionAllow && matchType == "expr" {
		for _, word := range wafExprWords(matchValue) {
			if wafExprForgeableVars[word] {
				return fmt.Errorf("allow + expr rule must not depend on client-forgeable variable %q; use ip, cidr, ip_group, geo or path instead", word)
			}
		}
	}
	return nil
}

// wafExprMaxLen 与数据面 expr.lua 的 _M.eval 长度上限保持一致。
const wafExprMaxLen = 1024

// validateWAFRedirectURL 校验 redirect 动作的目标地址。
//
// 数据面会把它原样写进 Location 响应头，因此：
//   - 只允许 http(s) 绝对地址或以单个 / 开头的站内路径；
//   - 拒绝 CR/LF 与控制字符（否则可构造响应头注入）；
//   - 拒绝 javascript:/data: 等浏览器可执行协议 —— 这类目标等于把 WAF
//     拦截页变成 XSS 跳板。
//
// 长度上限与 DTO 的 max=2048 一致。
func validateWAFRedirectURL(action, target string) error {
	if action != model.WAFActionRedirect {
		// 非 redirect 动作忽略该字段，不因历史残留值报错。
		return nil
	}
	if target == "" {
		return fmt.Errorf("redirect rule requires redirectUrl")
	}
	if len(target) > 2048 {
		return fmt.Errorf("redirectUrl too long (%d > 2048)", len(target))
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		// 允许可见 ASCII 与 UTF-8 多字节（>= 0x80）；拦截控制字符与空格。
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("redirectUrl contains control characters")
		}
		if c == ' ' {
			return fmt.Errorf("redirectUrl must not contain spaces")
		}
		// 浏览器会把 Location 里的 \ 规范化为 /，`/\evil.com` 等价于
		// `//evil.com`（协议相对地址），构成开放重定向。
		if c == '\\' {
			return fmt.Errorf("redirectUrl must not contain backslashes")
		}
	}
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		parsed, err := url.Parse(target)
		// 不带 %w 包装原始错误：url.Error 的文本含完整 URL，可能带敏感查询串。
		if err != nil {
			return fmt.Errorf("redirectUrl is not a valid URL")
		}
		if parsed.Host == "" {
			return fmt.Errorf("redirectUrl is missing a host")
		}
		// http://trusted.example.com@evil.com/ 的真实目标是 evil.com，
		// 但配置框里看起来像可信域 —— 现成的钓鱼手法，绝对地址一律拒绝。
		if parsed.User != nil {
			return fmt.Errorf("redirectUrl must not contain userinfo")
		}
		// url.Parse 不校验端口范围：http://a.test:99999/ 能通过解析，
		// 但浏览器会直接拒绝这个 Location。
		if p := parsed.Port(); p != "" {
			port, convErr := strconv.Atoi(p)
			if convErr != nil || port < 1 || port > 65535 {
				return fmt.Errorf("redirectUrl has an invalid port")
			}
		}
		return nil
	}
	// 站内相对路径：必须以 / 开头，且不能是 //host（协议相对地址）。
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") {
		return nil
	}
	return fmt.Errorf("redirectUrl must be an http(s) URL or a path starting with a single /")
}

// validateWAFExpr 做 expr 的基础校验：长度、字符、括号/引号平衡。
//
// 字符集刻意对齐数据面 expr.lua 的 tokenize()：Lua 对集合外的字符会直接
// tokenize 返回 nil → 规则静默永不命中（注释里明确写了这点）。提前在保存时
// 拒掉，避免「保存成功但永远不生效」。这里只做基础校验，不解释表达式语义，
// 也不引入新依赖。
func validateWAFExpr(expr string) error {
	if expr == "" {
		return fmt.Errorf("expr match value is empty")
	}
	if len(expr) > wafExprMaxLen {
		return fmt.Errorf("expr match value too long (%d > %d)", len(expr), wafExprMaxLen)
	}
	parenDepth, bracketDepth := 0, 0
	for i := 0; i < len(expr); {
		c := expr[i]
		switch c {
		case '"', '\'':
			// 引号内任意字符都合法（与 Lua 的字符串 token 一致），但必须配对闭合。
			quote := c
			j := i + 1
			for j < len(expr) && expr[j] != quote {
				j++
			}
			if j >= len(expr) {
				return fmt.Errorf("expr has unbalanced quote at byte %d", i)
			}
			i = j + 1
		case '(':
			parenDepth++
			i++
		case ')':
			parenDepth--
			if parenDepth < 0 {
				return fmt.Errorf("expr has unmatched ')'")
			}
			i++
		case '[':
			bracketDepth++
			i++
		case ']':
			bracketDepth--
			if bracketDepth < 0 {
				return fmt.Errorf("expr has unmatched ']'")
			}
			i++
		case ' ', '\t', ',':
			i++
		default:
			// Lua 的 tokenize 要求 word 以 [%a_] 开头：`1abc eq "x"`、
			// `.foo eq "x"` 会直接返回 nil，规则保存成功却永不命中。
			// 这里区分词首与词内，与数据面 expr.lua 保持一致。
			if !isWAFExprWordStart(c) {
				return fmt.Errorf("expr contains invalid character %q at byte %d", c, i)
			}
			for i < len(expr) && isWAFExprWordByte(expr[i]) {
				i++
			}
			continue
		}
	}
	if parenDepth != 0 {
		return fmt.Errorf("expr has unbalanced parentheses")
	}
	if bracketDepth != 0 {
		return fmt.Errorf("expr has unbalanced brackets")
	}
	return nil
}

// 词首集合对应 expr.lua tokenize 的 [%a_]：点、数字不能开头。
func isWAFExprWordStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isWAFExprWordByte(c byte) bool {
	return c == '_' || c == '.' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// validateGeoCodes 校验国家码：逗号分隔的 2 位字母（ISO 3166-1 alpha-2）。
// 与数据面 collectGeoCodes 对齐：那里会把长度非 2 的条目静默丢弃 → 永不命中。
func validateGeoCodes(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("geo match value is empty")
	}
	parts := strings.Split(v, ",")
	valid := 0
	for _, p := range parts {
		code := strings.TrimSpace(p)
		if len(code) != 2 || !isASCIILetter(code[0]) || !isASCIILetter(code[1]) {
			return fmt.Errorf("invalid geo country code %q: expected 2-letter codes separated by comma (e.g. CN,US)", p)
		}
		valid++
	}
	if valid == 0 {
		return fmt.Errorf("geo match value has no valid country code")
	}
	return nil
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// parseIPGroupCIDRs 把用户粘贴的文本解析成去重后的 CIDR 列表。
//
// 同时接受换行与逗号分隔 —— 用户从防火墙/云厂商控制台复制出来的
// 几乎都是逗号分隔，而从文件里贴的是换行分隔，两种都得支持。
//
// 非法条目**直接报错**而不是跳过：组里的 IP 写错了却静默丢弃，
// 用户会以为这条已经生效，实际防护范围比预期小 ——
// 这类"看起来配好了"的偏差在安全配置里比直接报错危险得多。
// 返回的错误里带上具体是第几行，便于用户定位。
func parseIPGroupCIDRs(raw string) ([]string, error) {
	const maxEntries = 4096
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ';' || r == '\t' || r == ' '
	})
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for i, f := range fields {
		v := strings.TrimSpace(f)
		if v == "" {
			continue
		}
		// 必须用**归一化后**的值去重和落库，不能拿原串：
		// 用户粘贴的列表里 "1.1.1.1" 与 "1.1.1.1/32" 语义相同，
		// 按原串去重会当成两条，组内容平白膨胀，且导出后 Lua 侧
		// 看到的是两种形态。
		norm, err := parseCIDROrIP(v)
		if err != nil {
			return nil, fmt.Errorf("invalid IP/CIDR %q at entry %d: %w", v, i+1, err)
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if len(out) > maxEntries {
		return nil, fmt.Errorf("ip group too large: %d entries (max %d)", len(out), maxEntries)
	}
	return out, nil
}

// ListIPGroups 返回对指定站点生效的 IP 组（本站 + 全局）。
// GEOStatus 是地理数据的可用性。
//
// 单独暴露一个接口而不是塞进 rules.json 让前端自己判断：
// 前端读不到 rules.json（在 agent 的数据目录里），
// 而"地理规则是否真的生效"必须让用户看得见 ——
// 否则配了 geo 规则、mmdb 又不存在时，界面一切正常但实际全部放行。
type GEOStatus struct {
	// Available 为 false 时，所有 geo 规则都不命中。
	Available bool `json:"available"`
	// Path 是 mmdb 的期望路径，便于用户排查"为什么不可用"。
	Path string `json:"path"`
}

func (w WAFService) GetGEOStatus() GEOStatus {
	p := filepath.Join(global.Dir.DataDir, "geo", "GeoIP.mmdb")
	st, err := os.Stat(p)
	return GEOStatus{
		Available: err == nil && st.Size() > 0,
		Path:      p,
	}
}

func (w WAFService) ListIPGroups(websiteID uint) ([]model.WAFIPGroup, error) {
	var groups []model.WAFIPGroup
	err := global.DB.
		Where("scope = ? OR website_id = ?", model.WAFScopeGlobal, websiteID).
		Order("scope asc, name asc").
		Find(&groups).Error
	return groups, err
}

func (w WAFService) CreateIPGroup(req request.WAFIPGroupCreate) error {
	if err := validateIPGroupName(req.Name); err != nil {
		return err
	}
	cidrs, err := parseIPGroupCIDRs(req.CIDRs)
	if err != nil {
		return err
	}
	if len(cidrs) == 0 {
		return fmt.Errorf("ip group must contain at least one IP/CIDR")
	}
	g := model.WAFIPGroup{
		Name: req.Name, Scope: req.Scope, WebsiteID: req.WebsiteID,
		Enabled: req.Enabled, Remark: req.Remark,
		CIDRs: strings.Join(cidrs, "\n"),
	}
	// 唯一索引在 (name, scope)，但 website_id 不在其中 ——
	// 同名同 scope 的两个站点组会撞唯一键。这里提前给出可读错误。
	if err := global.DB.Create(&g).Error; err != nil {
		return fmt.Errorf("create ip group %q: %w", req.Name, err)
	}
	return w.syncDataPlane()
}

func (w WAFService) UpdateIPGroup(req request.WAFIPGroupUpdate) error {
	var g model.WAFIPGroup
	if err := global.DB.First(&g, req.ID).Error; err != nil {
		return err
	}
	if req.Name != "" {
		if err := validateIPGroupName(req.Name); err != nil {
			return err
		}
		g.Name = req.Name
	}
	if req.Scope != "" {
		g.Scope = req.Scope
	}
	if req.WebsiteID > 0 {
		g.WebsiteID = req.WebsiteID
	}
	g.Enabled = req.Enabled
	g.Remark = req.Remark
	if req.CIDRs != "" {
		cidrs, err := parseIPGroupCIDRs(req.CIDRs)
		if err != nil {
			return err
		}
		if len(cidrs) == 0 {
			return fmt.Errorf("ip group must contain at least one IP/CIDR")
		}
		g.CIDRs = strings.Join(cidrs, "\n")
	}
	if err := global.DB.Save(&g).Error; err != nil {
		return err
	}
	return w.syncDataPlane()
}

func (w WAFService) DeleteIPGroup(id uint) error {
	if err := global.DB.Delete(&model.WAFIPGroup{}, id).Error; err != nil {
		return err
	}
	return w.syncDataPlane()
}

func (w WAFService) CreateRule(req request.WAFRuleCreate) error {
	return w.createRule(req, "manual")
}

func (w WAFService) createRule(req request.WAFRuleCreate, source string) error {
	if err := validateRuleMatchValue(req.MatchType, req.MatchValue); err != nil {
		return err
	}
	if err := validateAllowRule(req.Action, req.MatchType, req.MatchValue); err != nil {
		return err
	}
	if err := validateWAFRedirectURL(req.Action, req.RedirectURL); err != nil {
		return err
	}
	if req.Scope == model.WAFScopeSite && req.WebsiteID == 0 {
		return fmt.Errorf("site rule requires websiteId")
	}
	var expiresAt *time.Time
	if req.TTL > 0 {
		t := time.Now().Add(time.Duration(req.TTL) * time.Second)
		expiresAt = &t
	}
	// 非 redirect 动作不落库 redirectUrl：避免把未校验的脏值（CRLF、
	// javascript: 等）带进 rules.json，形成纵深防御缺口。
	redirectURL := req.RedirectURL
	if req.Action != model.WAFActionRedirect {
		redirectURL = ""
	}
	rule := model.WAFRule{
		Name: req.Name, Scope: req.Scope, WebsiteID: req.WebsiteID,
		Priority: req.Priority, MatchType: req.MatchType, MatchValue: req.MatchValue,
		MatchOp: req.MatchOp, Action: req.Action, TTL: req.TTL,
		ExpiresAt: expiresAt, Enabled: true,
		Source: source, Remark: req.Remark,
		KeepInspecting: req.KeepInspecting,
		RedirectURL:    redirectURL,
	}
	if err := global.DB.Create(&rule).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		_ = global.DB.Delete(&rule).Error
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

func (w WAFService) UpdateRule(req request.WAFRuleUpdate) error {
	var rule model.WAFRule
	if err := global.DB.First(&rule, req.ID).Error; err != nil {
		return err
	}
	original := rule
	// 只在匹配条件真的被改动时才校验 matchValue。
	//
	// 否则存量规则（引用已删除/改名的 IP 组、旧格式的 1.2.3.4/24、旧 expr）
	// 会连「只改备注或优先级」都保存不了 —— 必须先改成一个合法值才行，
	// 这是升级后的兼容性回归。
	if req.MatchType != original.MatchType || req.MatchValue != original.MatchValue {
		if err := validateRuleMatchValue(req.MatchType, req.MatchValue); err != nil {
			return err
		}
	}
	// allow + 可伪造维度 / allow + expr 引用可伪造变量的存量规则：
	// 只有「匹配条件完全没动」时才豁免，允许继续编辑备注/优先级等字段；
	// 一旦改了 action 或匹配条件就做全量校验，避免升级后老规则成为绕过入口。
	legacyAllow := original.Action == model.WAFActionAllow &&
		original.MatchType == req.MatchType && original.MatchValue == req.MatchValue
	if err := validateAllowRule(req.Action, req.MatchType, req.MatchValue); err != nil {
		if !legacyAllow {
			return err
		}
	}
	if err := validateWAFRedirectURL(req.Action, req.RedirectURL); err != nil {
		return err
	}
	rule.Name = req.Name
	rule.Priority = req.Priority
	rule.MatchType = req.MatchType
	rule.MatchValue = req.MatchValue
	rule.MatchOp = req.MatchOp
	rule.Action = req.Action
	// 非 redirect 动作清空该字段，避免历史残留值被原样导出到 rules.json。
	if req.Action == model.WAFActionRedirect {
		rule.RedirectURL = req.RedirectURL
	} else {
		rule.RedirectURL = ""
	}
	rule.Enabled = req.Enabled
	rule.Remark = req.Remark
	rule.KeepInspecting = req.KeepInspecting
	if req.TTL > 0 {
		rule.TTL = req.TTL
		t := time.Now().Add(time.Duration(req.TTL) * time.Second)
		rule.ExpiresAt = &t
	} else {
		rule.TTL = 0
		rule.ExpiresAt = nil
	}
	if err := global.DB.Save(&rule).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		_ = global.DB.Save(&original).Error
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

// ReorderRules 按给定顺序重排黑白名单优先级。
//
// 前端传的是「拖完之后看到的完整顺序」，这里按下标重新编号：
// 第一条 priority=1，第二条 2，以此类推。
// 用固定步长 10 而不是连续数字，是给后续在中间插入留出空间 ——
// 用户在列表里新建一条规则时不必重排全部。
func (w WAFService) ReorderRules(req request.WAFRuleReorder) error {
	if len(req.IDs) == 0 {
		return fmt.Errorf("reorder requires at least one rule id")
	}
	// 同一批里出现重复 ID 会让编号互相覆盖，先拒掉。
	seen := make(map[uint]bool, len(req.IDs))
	for _, id := range req.IDs {
		if id == 0 {
			return fmt.Errorf("reorder contains zero id")
		}
		if seen[id] {
			return fmt.Errorf("duplicate rule id in reorder: %d", id)
		}
		seen[id] = true
	}

	var originals []model.WAFRule
	if err := global.DB.Where("id IN ?", req.IDs).Find(&originals).Error; err != nil {
		return err
	}
	// 传了不存在的 ID 直接报错：静默忽略会让用户以为排序生效了，
	// 实际部分规则没动，而列表里看不出差别。
	if len(originals) != len(req.IDs) {
		found := make(map[uint]bool, len(originals))
		for _, r := range originals {
			found[r.ID] = true
		}
		var missing []uint
		for _, id := range req.IDs {
			if !found[id] {
				missing = append(missing, id)
			}
		}
		return fmt.Errorf("reorder references unknown rule ids: %v", missing)
	}

	backup := make(map[uint]int, len(originals))
	for _, r := range originals {
		backup[r.ID] = r.Priority
	}

	// 事务：中途失败要能整体回滚，否则规则优先级会处于半更新状态，
	// 而优先级直接决定名单的生效顺序，出错就是防护行为不确定。
	err := global.DB.Transaction(func(tx *gorm.DB) error {
		for i, id := range req.IDs {
			priority := (i + 1) * 10
			if err := tx.Model(&model.WAFRule{}).Where("id = ?", id).
				Update("priority", priority).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// 事务失败时 gorm 已自动 Rollback，DB 里就是原值，不需要再手工回滚。
		//
		// 曾经在这里多写一层手工回滚，副作用比看起来大：若事务是因
		// SQLITE_BUSY 失败的，回滚后再发 N 条 UPDATE 会抢同一把写锁、
		// 立刻再失败一遍，N 条错误日志把真正的根因（锁竞争）淹没。
		// 而那段注释写的「此时数据已经不可信」也是错的 —— 事务已回滚，
		// 数据恰恰是可信的，误导后续维护者以为事务不可靠。
		return err
	}

	if err := w.syncDataPlane(); err != nil {
		// 这里才需要手工回滚：事务已提交，DB 里是新值，
		// 但数据面（rules.json）还是旧的 —— 优先级与实际生效顺序不一致。
		for id, priority := range backup {
			if rbErr := global.DB.Model(&model.WAFRule{}).Where("id = ?", id).
				Update("priority", priority).Error; rbErr != nil {
				// 回滚失败必须留下痕迹：此时 DB 是新值、数据面是旧值，
				// 名单生效顺序处于不确定状态，需要人工介入。
				global.LOG.Errorf("[waf] reorder rollback failed for rule %d: %v", id, rbErr)
			}
		}
		if rbErr := w.syncDataPlane(); rbErr != nil {
			global.LOG.Errorf("[waf] reorder re-sync after rollback failed: %v", rbErr)
		}
		return err
	}
	return nil
}

func (w WAFService) DeleteRule(id uint) error {
	var original model.WAFRule
	if err := global.DB.First(&original, id).Error; err != nil {
		return err
	}
	if err := global.DB.Delete(&original).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		_ = global.DB.Create(&original).Error
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

// ==================== 机器人 / 探测策略 ====================

func (w WAFService) GetOption(websiteID uint) (*model.WAFOption, error) {
	var opt model.WAFOption
	err := global.DB.Where("website_id = ?", websiteID).First(&opt).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return &model.WAFOption{WebsiteID: websiteID, AllowGoodBots: true, BlockBadBots: true, ProbeMaxURIs: 60, ProbeWindow: 60, ProbeMaxRPS: 120}, nil
		}
		return nil, err
	}
	return &opt, nil
}

func (w WAFService) UpdateOption(req request.WAFOptionUpdate) error {
	var opt model.WAFOption
	err := global.DB.Where("website_id = ?", req.WebsiteID).First(&opt).Error
	wasNew := errors.Is(err, gorm.ErrRecordNotFound)
	original := opt
	if err != nil {
		if !wasNew {
			return err
		}
		opt = model.WAFOption{WebsiteID: req.WebsiteID, AllowGoodBots: true, BlockBadBots: true, ProbeMaxURIs: 60, ProbeWindow: 60, ProbeMaxRPS: 120}
	}
	opt.BotEnabled = req.BotEnabled
	opt.AllowGoodBots = req.AllowGoodBots
	opt.BlockBadBots = req.BlockBadBots
	opt.ProbeEnabled = req.ProbeEnabled
	if req.ProbeMaxURIs > 0 {
		opt.ProbeMaxURIs = req.ProbeMaxURIs
	}
	if req.ProbeWindow > 0 {
		opt.ProbeWindow = req.ProbeWindow
	}
	if req.ProbeMaxRPS > 0 {
		opt.ProbeMaxRPS = req.ProbeMaxRPS
	}
	// Mode / 拦截页 / 检测器开关：没传保持原有，传了空串就真的清空。
	// 刻意不用 `= req.X` 直接赋值 —— 前端只提交部分字段时（老版本前端、
	// 或某个调用方只想改 bot 开关），直接赋值会把没带的字段清空。
	//
	// 这几个字段用 *string 而不是 string，就是为了表达上面这两个状态：
	// 用 string 时「清空自定义拦截页文案」「重新勾选全部检测器」都会传空串，
	// 而 `!= ""` 判断会把它当成没改 —— 用户点了取消勾选、清空了输入框，
	// 保存后一看什么都没变，且没有任何报错。
	if req.Mode != "" {
		opt.Mode = req.Mode
	}
	if req.BlockPageTitle != nil {
		opt.BlockPageTitle = *req.BlockPageTitle
	}
	if req.BlockPageBody != nil {
		opt.BlockPageBody = *req.BlockPageBody
	}
	if req.BlockPageBgColor != nil {
		opt.BlockPageBgColor = *req.BlockPageBgColor
	}
	if req.BlockPageTextColor != nil {
		opt.BlockPageTextColor = *req.BlockPageTextColor
	}
	if req.DisabledDetectors != nil {
		opt.DisabledDetectors = *req.DisabledDetectors
	}
	if req.SemanticLevel != "" {
		opt.SemanticLevel = req.SemanticLevel
	}
	if req.BotLevel != "" {
		opt.BotLevel = req.BotLevel
	}
	if err := global.DB.Save(&opt).Error; err != nil {
		return err
	}
	if err := w.syncDataPlane(); err != nil {
		if wasNew {
			_ = global.DB.Delete(&opt).Error
		} else {
			_ = global.DB.Save(&original).Error
		}
		_ = w.syncDataPlane()
		return err
	}
	return nil
}

// ==================== Webhook 外发设置 ====================

// settingValue 读一条设置，缺失时返回 fallback。
// 升级上来的机器不会有新增的 key，缺 key 必须等价于默认值而不是错误。
func settingValue(key, fallback string) string {
	if item, err := settingRepo.Get(settingRepo.WithByKey(key)); err == nil {
		return item.Value
	}
	return fallback
}

// wafWebhookSecretPrefix 标记「这是本版本写入的密文」。
// 没有前缀的值一律按历史明文处理：否则 EncryptKey 变更 / 丢失导致解密失败时，
// 密文会被原样当成 HMAC 密钥，所有加签告警静默失效，而面板仍显示 secretSet。
const wafWebhookSecretPrefix = "enc:v1:"

// webhookSecretFromSetting 读取加签密钥：带前缀的是密文，其余是历史明文。
// 密文解不开时返回空串并记 ERR，绝不用密文原文当密钥。
func webhookSecretFromSetting() string {
	stored := settingValue("WAFWebhookSecret", "")
	if stored == "" {
		return ""
	}
	if !strings.HasPrefix(stored, wafWebhookSecretPrefix) {
		return stored // 升级前写入的明文
	}
	plain, err := encrypt.StringDecrypt(strings.TrimPrefix(stored, wafWebhookSecretPrefix))
	if err != nil || plain == "" {
		if global.LOG != nil {
			global.LOG.Errorf("[waf] cannot decrypt WAFWebhookSecret; signing is disabled, please re-enter the secret")
		}
		return ""
	}
	return plain
}

func (w WAFService) GetWebhookSetting() (map[string]interface{}, error) {
	// 用「能否解密出密钥」而不是「DB 里有没有值」判断：密文解不开时
	// 管理员应看到「未设置」并被提示重新粘贴，而不是以为配置仍然有效。
	secret := webhookSecretFromSetting()
	enabled := settingValue("WAFWebhookEnable", "false")
	res := map[string]interface{}{
		"enable":   enabled == "true" || enabled == "enable",
		"method":   settingValue("WAFWebhookMethod", "custom"),
		"url":      settingValue("WAFWebhookURL", ""),
		"authType": settingValue("WAFWebhookAuthType", webhook_sender.AuthNone),
		"keyword":  settingValue("WAFWebhookKeyword", ""),
		// secret 一律不下发：它是加签密钥，拿到就能伪造消息。
		// 前端只需要知道「有没有设置过」，用来决定占位文案是
		// 「粘贴 SEC 开头的密钥」还是「留空则不修改」。
		"secretSet": secret != "",
	}
	return res, nil
}

// resolveWebhookAuth 校验并归一化认证配置。
//
// 显式报错而不是静默降级：用户选了加签但渠道是企微，静默当成「无认证」
// 的表现是消息发得出去、但上游那条通道其实是关闭校验的 —— 看起来一切正常，
// 直到某天有人发现机器人可以被任意伪造。宁可保存失败并说明原因。
func resolveWebhookAuth(method, authType, keyword string) (string, error) {
	switch authType {
	case "", webhook_sender.AuthNone:
		return webhook_sender.AuthNone, nil
	case webhook_sender.AuthKeyword:
		if strings.TrimSpace(keyword) == "" {
			return "", fmt.Errorf("认证方式为关键词时必须填写关键词")
		}
		return webhook_sender.AuthKeyword, nil
	case webhook_sender.AuthSign:
		if method != constant.DingTalk {
			return "", fmt.Errorf("加签认证仅钉钉支持，当前通知渠道为 %q", method)
		}
		return webhook_sender.AuthSign, nil
	default:
		return "", fmt.Errorf("不支持的认证方式: %s", authType)
	}
}

// webhookOptionsFromRequest 把表单值 + 已保存的密钥组装成一次外发的参数。
//
// 加签密钥留空表示沿用已保存的：密钥是 40 多位随机串，前端不会拿到明文，
// 强迫用户每次保存都重新粘贴一遍既做不到也没必要。
func webhookOptionsFromRequest(method, url, authType, keyword, secret string) (webhook_sender.Options, error) {
	if method == "" {
		method = constant.Custom
	}
	normalized, err := resolveWebhookAuth(method, authType, keyword)
	if err != nil {
		return webhook_sender.Options{}, err
	}
	if normalized == webhook_sender.AuthSign && secret == "" {
		secret = webhookSecretFromSetting()
		if secret == "" {
			return webhook_sender.Options{}, fmt.Errorf("认证方式为加签时必须填写加签密钥")
		}
	}
	return webhook_sender.Options{
		Method:   method,
		URL:      url,
		AuthType: normalized,
		Keyword:  strings.TrimSpace(keyword),
		Secret:   secret,
	}, nil
}

// TestWebhook 用**表单当前值**发一条测试消息（不要求先保存）。
//
// 为什么值得单独做一个接口：钉钉/企微的机器人有一堆安全设置（关键词、
// 加签、IP 白名单），配错的表现都是「一条消息也收不到」，而唯一的反馈
// 只有日志里一行 send webhook failed。让用户配完立刻点一下，能拿到
// 上游原话（例如 errcode=310000 关键词不匹配），不必等真有攻击才发现。
func (w WAFService) TestWebhook(req request.WAFWebhookUpdate) error {
	if req.URL == "" {
		return fmt.Errorf("未配置 Webhook 地址")
	}
	opts, err := webhookOptionsFromRequest(req.Method, req.URL, req.AuthType, req.Keyword, req.Secret)
	if err != nil {
		return err
	}
	payload, err := webhook_sender.BuildWebhookPayload(opts.Method,
		"[3panel WAF] 测试消息", "收到这条消息说明攻击通知配置可用。", opts.KeywordPrefix())
	if err != nil {
		return err
	}
	return webhook_sender.SendWithOptions(opts, payload, nil)
}

func (w WAFService) UpdateWebhookSetting(req request.WAFWebhookUpdate) error {
	opts, err := webhookOptionsFromRequest(req.Method, req.URL, req.AuthType, req.Keyword, req.Secret)
	if err != nil {
		return err
	}
	values := map[string]string{
		"WAFWebhookEnable":   fmt.Sprintf("%v", req.Enable),
		"WAFWebhookMethod":   opts.Method,
		"WAFWebhookURL":      req.URL,
		"WAFWebhookAuthType": opts.AuthType,
		"WAFWebhookKeyword":  opts.Keyword,
	}
	if req.Secret != "" {
		// 加签密钥是凭据，不能明文落库（拿到就能伪造消息）。写入前加密。
		enc, err := encrypt.StringEncrypt(strings.TrimSpace(req.Secret))
		if err != nil {
			return err
		}
		values["WAFWebhookSecret"] = wafWebhookSecretPrefix + enc
	}
	for key, value := range values {
		var item model.Setting
		err := global.DB.Where("key = ?", key).First(&item).Error
		if err != nil {
			if err := global.DB.Create(&model.Setting{Key: key, Value: value}).Error; err != nil {
				return err
			}
			continue
		}
		if err := global.DB.Model(&item).Update("value", value).Error; err != nil {
			return err
		}
	}
	return nil
}

// ==================== 日志 ====================

func (w WAFService) SearchLogs(req request.WAFLogSearch) (int64, []model.WAFLog, error) {
	var (
		total int64
		logs  []model.WAFLog
	)
	db := global.DB.Model(&model.WAFLog{})
	if req.WebsiteID > 0 {
		db = db.Where("website_id = ?", req.WebsiteID)
	}
	if req.AttackType != "" {
		db = db.Where("attack_type = ?", req.AttackType)
	}
	if req.IP != "" {
		db = db.Where("ip = ?", req.IP)
	}
	if req.RuleID != "" {
		db = db.Where("rule_id = ?", req.RuleID)
	}
	if req.Action != "" {
		db = db.Where("action = ?", req.Action)
	}
	if req.FalsePositive != nil {
		db = db.Where("false_positive = ?", *req.FalsePositive)
	}
	if req.StartTime > 0 {
		db = db.Where("created_at >= ?", time.Unix(req.StartTime, 0))
	}
	if req.EndTime > 0 {
		db = db.Where("created_at <= ?", time.Unix(req.EndTime, 0))
	}
	if err := db.Count(&total).Error; err != nil {
		return 0, nil, err
	}
	order := wafLogOrder(req)
	err := db.Order(order).Offset((req.Page - 1) * req.PageSize).Limit(req.PageSize).Find(&logs).Error
	return total, logs, err
}

// wafLogSortableColumns 是日志查询允许排序的列白名单。
// 白名单是必须的：Order 的字符串会被拼进 SQL ORDER BY，
// 直接透传前端传来的列名等于开放 SQL 注入面。
var wafLogSortableColumns = map[string]string{
	"":               "created_at",
	"created_at":     "created_at",
	"ip":             "ip",
	"attack_type":    "attack_type",
	"action":         "action",
	"duration_ms":    "duration_ms",
	"path":           "path",
	"website_id":     "website_id",
	"false_positive": "false_positive",
}

// wafLogOrder 组装 ORDER BY 子句。列名走白名单映射，
// 未知列一律退回 created_at；方向只认 asc/desc，其余按 desc。
// 附加 id 作为次级排序键：created_at 有秒级精度，同秒插入的多条记录
// 若不追加 tie-breaker，分页时会出现同一条记录在两页里各出现一次。
func wafLogOrder(req request.WAFLogSearch) string {
	col, ok := wafLogSortableColumns[req.OrderBy]
	if !ok {
		col = "created_at"
	}
	dir := "desc"
	if strings.EqualFold(req.Order, "asc") {
		dir = "asc"
	}
	if col == "created_at" {
		return "created_at " + dir + ", id " + dir
	}
	return col + " " + dir + ", id " + dir
}

// csvCell 对单个 CSV 单元格做公式注入防护 + 引号转义。
//
// l.Path / l.UserAgent / l.Detail / DispositionRemark 来自请求，攻击者可控，
// 可以写成 =HYPERLINK(...) 之类。Excel / Sheets 打开 CSV 时会把以 = + - @ 或
// tab / CR 开头的单元格当公式执行。前置一个单引号 ' 让表格软件把它当文本
// （单引号在表格里不可见），再做引号转义与包裹。只用于 CSV 分支，JSON 分支不变。
func csvCell(s string) string {
	if s != "" {
		// 表格软件会先 trim 前导空白再判断是否公式：`  =HYPERLINK(...)`
		// 同样会被执行，只看 s[0] 会漏掉这类变体。
		trimmed := strings.TrimLeft(s, " \t\r\n")
		if trimmed != "" {
			first := trimmed[0]
			if first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r' {
				s = "'" + s
			}
		}
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// ExportLogs 导出日志（json/csv）
func (w WAFService) ExportLogs(req request.WAFLogSearch) (string, []byte, error) {
	req.Page, req.PageSize = 1, 10000
	_, logs, err := w.SearchLogs(req)
	if err != nil {
		return "", nil, err
	}
	if req.Format == "csv" {
		var sb strings.Builder
		sb.WriteString("time,website,attack_type,action,rule,ip,area,method,path,user_agent,detail,false_positive,disposition_remark\n")
		for _, l := range logs {
			row := []string{l.CreatedAt.Format(time.RFC3339), l.WebsiteName, l.AttackType, l.Action, l.RuleName, l.IP, l.Area, l.Method, l.Path, l.UserAgent, l.Detail, strconv.FormatBool(l.FalsePositive), l.DispositionRemark}
			for i, c := range row {
				if i > 0 {
					sb.WriteString(",")
				}
				sb.WriteString(csvCell(c))
			}
			sb.WriteString("\n")
		}
		return "csv", []byte(sb.String()), nil
	}
	content, err := json.Marshal(logs)
	return "json", content, err
}

// AddRuleFromLog 日志页一键加白
func (w WAFService) AddRuleFromLog(logID uint, action string) error {
	var l model.WAFLog
	if err := global.DB.First(&l, logID).Error; err != nil {
		return err
	}
	if action != model.WAFActionAllow && action != model.WAFActionDeny && action != model.WAFActionLog {
		action = model.WAFActionAllow
	}
	return w.CreateRule(request.WAFRuleCreate{
		Name:       fmt.Sprintf("from-log-%d", l.ID),
		Scope:      model.WAFScopeSite,
		WebsiteID:  l.WebsiteID,
		MatchType:  "ip",
		MatchValue: l.IP,
		MatchOp:    "exact",
		Action:     action,
		Priority:   10,
		Remark:     fmt.Sprintf("path=%s attack=%s", l.Path, l.AttackType),
	})
}

func (w WAFService) MarkFalsePositive(req request.WAFFalsePositiveOp) error {
	var log model.WAFLog
	if err := global.DB.First(&log, req.LogID).Error; err != nil {
		return err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = 24 * 60 * 60
	}
	if ttl < 60 || ttl > 30*24*60*60 {
		return fmt.Errorf("false positive allow TTL must be between 60 and 2592000 seconds")
	}
	matchType, matchValue := "", ""
	quotedIP, ipOK := quoteWAFExprValue(log.IP)
	quotedPath, pathOK := quoteWAFExprValue(log.Path)
	if log.IP != "" && log.Path != "" && ipOK && pathOK {
		// 最理想也最保守：精确到「该 IP 对该 path」的 expr 规则。
		matchType = "expr"
		matchValue = "ip in " + quotedIP + " and path eq " + quotedPath
	} else if log.Path != "" && !pathOK {
		// path 同时含单双引号，拼不进任何一边的引号，也就无法表达「仅该 path」。
		// 旧实现在这里降级成 matchType="ip" 的 allow —— 等于把该 IP 的所有请求
		// 放行最长 30 天，而管理员以为只放行了这一条误报。返回明确错误，交管理员
		// 手工建规则，绝不静默放宽到整 IP。
		return fmt.Errorf("false positive log %d path contains both single and double quotes; cannot build a path-scoped allow rule, please create the rule manually", log.ID)
	} else if log.IP != "" && !ipOK {
		return fmt.Errorf("false positive log %d IP contains both single and double quotes; cannot build a scoped allow rule, please create the rule manually", log.ID)
	} else if log.IP != "" && log.Path == "" {
		// 日志没有 path，只剩 IP：按 IP 放行等于把该 IP 的全部请求放行最长 30 天，
		// 而管理员只确认了「这一条误报」。与 path 含引号的处理保持一致，返回明确
		// 错误交管理员手工建规则，绝不静默放宽到整 IP。
		return fmt.Errorf("false positive log %d has no request path; refusing to allow the whole IP, please create a path-scoped rule manually", log.ID)
	} else if log.Path != "" && log.IP == "" {
		// 日志缺 IP（采集异常 / 旧数据 / 脱敏）时若降级成 allow + path，
		// 该路径会在 TTL 内对所有来源 IP 关闭拦截（KeepInspecting 只记不拦），
		// 覆盖面比刚禁掉的「整 IP 放行」还宽，且管理员以为只放行了这一条
		// 误报。与其它无法精确表达作用域的分支保持一致：明确报错，交人工建规则。
		return fmt.Errorf("false positive log %d has no client IP; refusing to create a path-only allow rule, please create the rule manually", log.ID)
	}
	if matchValue == "" {
		return fmt.Errorf("log has no path or IP for temporary allow rule")
	}
	originalFalsePositive, originalRemark, originalAt := log.FalsePositive, log.DispositionRemark, log.DispositionAt
	now := time.Now()
	log.FalsePositive = true
	log.DispositionRemark = req.Remark
	log.DispositionAt = &now
	if err := global.DB.Save(&log).Error; err != nil {
		return err
	}
	remark := fmt.Sprintf("false positive log %d", log.ID)
	if req.Remark != "" {
		remark += ": " + req.Remark
	}
	if err := w.createRule(request.WAFRuleCreate{
		Name:       fmt.Sprintf("false-positive-%d", log.ID),
		Scope:      model.WAFScopeSite,
		WebsiteID:  log.WebsiteID,
		Priority:   10,
		MatchType:  matchType,
		MatchValue: matchValue,
		MatchOp:    "exact",
		Action:     model.WAFActionAllow,
		TTL:        ttl,
		Remark:     remark,
		// 误报反馈默认开启「加白时仍检测」：
		// 用户点这一下是为了"别再拦我"，不是"别再让我看见"。
		// 默认彻底放行的话，这条攻击后续就彻底消失在视野里 ——
		// 万一误报的是真攻击，运营无从察觉。
		KeepInspecting: true,
	}, "false_positive"); err != nil {
		log.FalsePositive, log.DispositionRemark, log.DispositionAt = originalFalsePositive, originalRemark, originalAt
		_ = global.DB.Save(&log).Error
		return err
	}
	// 误报样本一并入上报队列。
	//
	// 这是质量最高的候选信号：用户亲自确认「这个请求不该被拦」，
	// 比自动收集的 deny 事件准确得多。用于上游反馈与规则调优，
	// 任何上报都只是候选，不会因此改动本机的拦截行为。
	if log.Layer == "subscription" {
		// 订阅黑名单命中不是误报报告的内容：该 IP 是被公开源标记的，
		// 用户觉得误报说明上游数据有偏差，应反馈给上游而不是当攻击样本上报。
		global.LOG.Debugf("[waf] skip false-positive report for subscription block: log %d", log.ID)
	} else {
		enqueueReports([]WAFReportEvent{{
			IP:            log.IP,
			AttackType:    log.AttackType,
			URL:           log.Path,
			Payload:       log.Detail,
			Method:        log.Method,
			UA:            log.UserAgent,
			Website:       wafSiteHash(log.WebsiteName),
			FalsePositive: true,
		}})
	}
	return nil
}

func quoteWAFExprValue(value string) (string, bool) {
	if !strings.Contains(value, `"`) {
		return `"` + value + `"`, true
	}
	if !strings.Contains(value, `'`) {
		return `'` + value + `'`, true
	}
	return "", false
}

// CleanExpiredRules 定时清理过期名单
func (w WAFService) CleanExpiredRules() {
	result := global.DB.Where("expires_at IS NOT NULL AND expires_at < ?", time.Now()).Delete(&model.WAFRule{})
	if result.Error != nil {
		global.LOG.Errorf("[waf] clean expired rules failed: %v", result.Error)
		return
	}
	if result.RowsAffected > 0 {
		if err := w.syncDataPlane(); err != nil {
			global.LOG.Errorf("[waf] sync rules after expiry cleanup failed: %v", err)
		}
	}
}

// CleanExpiredLogs 按保留天数清理日志（默认 30 天）
func (w WAFService) CleanExpiredLogs() {
	days := 30
	if item, err := settingRepo.Get(settingRepo.WithByKey("WAFLogRetentionDays")); err == nil && item.Value != "" {
		if n, err := strconv.Atoi(item.Value); err == nil && n > 0 {
			days = n
		}
	}
	if err := global.DB.Where("created_at < ?", time.Now().AddDate(0, 0, -days)).Delete(&model.WAFLog{}).Error; err != nil {
		global.LOG.Errorf("[waf] clean expired logs failed: %v", err)
	}
}

// WAF 日志缓冲读取上限。数据面每分钟轮转一次，正常文件远小于这些值。
// 旧实现 afero.ReadFile + strings.Split 会把整个文件读进内存再拆行，
// 峰值内存是文件大小的 2-4 倍；轮转一旦卡住就可能把 agent 进程撑爆。
// 声明为 var 便于单测把上限调低来构造「大文件」而不必真写几十 MB。
var (
	// 参考 files.MaxReadFileSize 的 io.LimitReader 写法，但按 WAF 场景取更小的上限。
	wafIngestMaxFileSize = int64(64 * 1024 * 1024)
	// 单行 JSON 上限：超过即丢弃该行，读取时按这个上限钳住峰值内存。
	wafIngestMaxLineSize = 1024 * 1024
	// 单轮最多入库条数，防止数据面异常刷事件把 DB 与内存写爆。
	wafIngestMaxEntries = 200000
)

// readIngestLine 有界地读取一行（含结尾换行）。
//
// bufio.Reader.ReadBytes 会把整行读进内存；一个不带换行的超长字段能把
// 几十 MB 一次性读进来，让 wafIngestMaxLineSize 从事前硬上限退化成事后判断。
// 这里用 ReadSlice 分块累积，累计超过 maxLine 就丢弃整行并跳到下一个换行，
// 峰值内存始终钳在 maxLine 量级。n 是实际消费的字节数（含被丢弃部分），
// 供上层按字节上限推进。
func readIngestLine(br *bufio.Reader, maxLine int) (line []byte, n int64, err error, tooLong bool) {
	var buf []byte
	for {
		chunk, e := br.ReadSlice('\n')
		n += int64(len(chunk))
		if len(buf)+len(chunk) > maxLine {
			tooLong = true
		}
		if !tooLong {
			buf = append(buf, chunk...)
		}
		if e == bufio.ErrBufferFull {
			continue
		}
		if tooLong {
			return nil, n, e, true
		}
		return buf, n, e, false
	}
}

// IngestLogs 从数据面缓冲文件批量入库并轮转
func (w WAFService) IngestLogs() {
	fileOp := files.NewFileOp()
	confDir, err := wafHostConfDir()
	if err != nil {
		return
	}
	logPath := path.Join(wafutils.HostWAFDir(confDir), "waf_events.log")
	tmpPath := logPath + ".collecting"
	// 上一轮 DB 写失败会留下 .collecting。必须优先处理它：此时若直接把主文件
	// rename 过来，会覆盖整批尚未入库的事件，等于把它们悄悄丢掉。
	retrying := fileOp.Stat(tmpPath)
	if retrying {
		if global.LOG != nil {
			global.LOG.Warnf("[waf] retrying leftover %s from a previous failed ingest", tmpPath)
		}
	} else {
		if !fileOp.Stat(logPath) {
			return
		}
		// 先改名再读取，避免读取与清空之间新写入的事件丢失
		if err := os.Rename(logPath, tmpPath); err != nil {
			if global.LOG != nil {
				global.LOG.Errorf("[waf] rotate log buffer failed: %v", err)
			}
			return
		}
	}
	// 只有成功入库（或文件为空）才删除；DB 写失败时保留 .collecting 供下一轮
	// 重试。代价是部分成功的批次可能产生少量重复审计记录，但比整批攻击日志
	// 永久消失要好。
	ingested := false
	defer func() {
		if ingested {
			_ = os.Remove(tmpPath)
		}
	}()

	f, err := os.Open(tmpPath)
	if err != nil {
		if global.LOG != nil {
			global.LOG.Errorf("[waf] open log buffer failed: %v", err)
		}
		return
	}
	defer f.Close()

	// 文件大小上限：先探测给出告警，读取量再按字节钳死（参考 file.go 的写法）。
	if st, statErr := f.Stat(); statErr == nil && st.Size() > wafIngestMaxFileSize {
		if global.LOG != nil {
			global.LOG.Warnf("[waf] ingest buffer %s is %d bytes, exceeds cap %d; remaining lines are kept for the next round", tmpPath, st.Size(), wafIngestMaxFileSize)
		}
	}

	// 逐行流式读取。这里用 bufio.Reader 而不是 Scanner：达到上限时必须能把
	// 「尚未消费的原始字节」写回 .collecting 供下一轮继续，Scanner 的预读缓冲
	// 无法还原这部分数据，旧实现会直接把整批剩余日志永久丢弃。
	// bufio.Reader:WriteTo 能把内部缓冲 + 底层文件剩余一次性写出，正好够用。
	br := bufio.NewReader(f)
	var logs []model.WAFLog
	var consumed int64
	var pending []byte // 触发上限 / 读错误时未解析的原始字节
	var scanErr error
	truncated := false
	for {
		line, n, readErr, tooLong := readIngestLine(br, wafIngestMaxLineSize)
		consumed += n
		if tooLong {
			// 单行异常：丢弃这一行并记 WARN，且不写回，否则下一轮会撞上
			// 同一行无限重试。
			if global.LOG != nil {
				global.LOG.Warnf("[waf] ingest buffer skipped an overlong line (%d bytes)", n)
			}
			if readErr != nil && readErr != io.EOF {
				scanErr = readErr
			}
			if readErr != nil {
				break
			}
			continue
		}
		// 在处理当前行之前判断上限：pending 必须是完整、未解析的一行。
		// 字节上限要求本轮至少推进过一行，否则「一行就超过字节预算」会
		// 导致每轮都写回同一行、永远无法收敛。
		if len(logs) >= wafIngestMaxEntries || (consumed > wafIngestMaxFileSize && len(logs) > 0) {
			truncated = true
			pending = line
			break
		}
		if readErr != nil && readErr != io.EOF {
			// 底层读错误：把已读到的部分行一并写回，避免这一截内容丢失。
			scanErr = readErr
			pending = line
			break
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed != "" {
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(trimmed), &raw); err == nil {
				log := model.WAFLog{}
				log.WebsiteID = toUint(raw["websiteId"])
				log.WebsiteName = toString(raw["websiteName"])
				log.RuleID = toString(raw["ruleId"])
				log.RuleName = toString(raw["ruleName"])
				log.Layer = toString(raw["layer"])
				log.AttackType = toString(raw["attackType"])
				log.Action = toString(raw["action"])
				log.IP = toString(raw["ip"])
				log.Method = toString(raw["method"])
				log.Path = toString(raw["path"])
				log.Query = toString(raw["query"])
				log.UserAgent = toString(raw["userAgent"])
				log.Detail = toString(raw["detail"])
				log.RequestBody = toString(raw["requestBody"])
				log.DurationMs = toFloat(raw["durationMs"])
				if ts, ok := raw["time"].(float64); ok {
					log.CreatedAt = time.Unix(int64(ts), 0)
				}
				logs = append(logs, log)
			}
		}
		if readErr != nil { // io.EOF
			break
		}
	}
	if scanErr != nil {
		if global.LOG != nil {
			global.LOG.Warnf("[waf] ingest buffer scan stopped (%v); ingested %d logs, remaining bytes are kept", scanErr, len(logs))
		}
	} else if truncated {
		if global.LOG != nil {
			global.LOG.Warnf("[waf] ingest buffer hit %d entries / %d bytes; remaining lines are kept for the next round", wafIngestMaxEntries, wafIngestMaxFileSize)
		}
	}

	// 有剩余就先准备一个残片文件；等 DB 结果确定后再决定是覆盖 .collecting
	//（只留剩余）还是整个删除。任何一步写失败都必须保留完整的原始批次：
	// 绝不能用残缺文件覆盖它，也绝不能落到「删除整批」的分支。
	remainPath := tmpPath + ".remain"
	hasRemainder := truncated || scanErr != nil
	keepWholeBatch := false
	if hasRemainder {
		rf, createErr := os.OpenFile(remainPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if createErr != nil {
			if global.LOG != nil {
				global.LOG.Errorf("[waf] cannot create remainder file %s: %v; keeping the whole batch for retry", remainPath, createErr)
			}
			keepWholeBatch = true
			_ = os.Remove(remainPath)
		} else {
			var writeErr error
			if len(pending) > 0 {
				if _, err := rf.Write(pending); err != nil {
					writeErr = err
				}
			}
			if writeErr == nil {
				if _, err := br.WriteTo(rf); err != nil {
					writeErr = err
				}
			}
			if closeErr := rf.Close(); closeErr != nil && writeErr == nil {
				writeErr = closeErr
			}
			if writeErr != nil {
				if global.LOG != nil {
					global.LOG.Errorf("[waf] cannot write ingest remainder %s: %v; keeping the whole batch for retry", remainPath, writeErr)
				}
				keepWholeBatch = true
				_ = os.Remove(remainPath)
			}
		}
	}
	if keepWholeBatch {
		// 不入库、不删除：完整的 .collecting 留到下一轮整批重试。
		return
	}

	enrichWAFWebsiteNames(logs)

	if reader, geoErr := geo.NewGeo(); geoErr == nil {
		enrichWAFAreas(logs, func(ip string) (string, error) {
			return geo.GetIPLocation(reader, ip, "zh")
		})
		_ = reader.Close()
	}
	if len(logs) > 0 {
		if err := global.DB.CreateInBatches(logs, 100).Error; err != nil {
			if global.LOG != nil {
				global.LOG.Errorf("[waf] ingest logs failed (batch kept for retry): %v", err)
			}
			_ = os.Remove(remainPath)
			return // 保留完整 .collecting，下一轮优先重试
		}
		w.pushWebhooks(logs)
		w.pushReports(logs)
	}
	if hasRemainder {
		// 已入库的部分不再重试，只保留未消费的行。
		if err := os.Rename(remainPath, tmpPath); err != nil {
			if global.LOG != nil {
				global.LOG.Errorf("[waf] cannot keep ingest remainder %s: %v; whole batch will be retried", remainPath, err)
			}
			_ = os.Remove(remainPath)
			return
		}
		return // ingested 保持 false：.collecting 里还有数据
	}
	_ = os.Remove(remainPath)
	ingested = true
}

// enrichWAFWebsiteNames 按 websiteId 批量回查站点主域名，填充数据面未写入的 WebsiteName。
//
// 数据面 access.lua 的 log_event 只带 websiteId、不写 websiteName（Lua 侧无法在不改
// nginx 模板的前提下注入），于是 webhook 文本 "site: %s"、误报上报的 wafSiteHash、
// CSV 导出的 website 列与站点排行一直拿到空值。这里以 agent 侧 DB 为准按 id 反查：
// 收集本批次出现的 websiteId 去重后一次 IN 查询取回，避免逐条查库（N+1）。
//
// 站点名取 PrimaryDomain（primary_domain 列）：前端用它拼 http://<name><path>，
// 网站相关审计注解回查站名也用该列；Alias 是别名，不适合做 host / 上报标识。
// 日志自带非空 websiteName 时优先保留不覆盖；查询失败或站点已删除时保持空值、
// 仅记 DEBUG/WARN，绝不阻断后续 CreateInBatches 入库。
func enrichWAFWebsiteNames(logs []model.WAFLog) {
	ids := make([]uint, 0)
	seen := make(map[uint]bool)
	for i := range logs {
		id := logs[i].WebsiteID
		if id == 0 || logs[i].WebsiteName != "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return
	}
	var websites []model.Website
	if err := global.DB.Select("id", "primary_domain").Where("id IN ?", ids).Find(&websites).Error; err != nil {
		if global.LOG != nil {
			global.LOG.Warnf("[waf] resolve website names for ingested logs failed: %v", err)
		}
		return
	}
	names := make(map[uint]string, len(websites))
	for _, site := range websites {
		names[site.ID] = site.PrimaryDomain
	}
	missing := 0
	for i := range logs {
		if logs[i].WebsiteName != "" {
			continue
		}
		if name, ok := names[logs[i].WebsiteID]; ok {
			logs[i].WebsiteName = name
		} else if logs[i].WebsiteID != 0 {
			missing++
		}
	}
	if missing > 0 && global.LOG != nil {
		global.LOG.Debugf("[waf] %d ingested logs reference website ids with no matching website; websiteName left empty", missing)
	}
}

func enrichWAFAreas(logs []model.WAFLog, lookup func(string) (string, error)) {
	if lookup == nil {
		return
	}
	cache := make(map[string]string)
	for i := range logs {
		if logs[i].IP == "" || logs[i].Area != "" {
			continue
		}
		if area, ok := cache[logs[i].IP]; ok {
			logs[i].Area = area
			continue
		}
		area, err := lookup(logs[i].IP)
		if err != nil {
			continue
		}
		area = strings.TrimSpace(area)
		cache[logs[i].IP] = area
		logs[i].Area = area
	}
}

// wafWebhookOptions 读取外发设置（含认证方式）。
// 第二个返回值表示「是否真的需要外发」—— 关闭或没填地址时为 false。
func wafWebhookOptions() (webhook_sender.Options, bool) {
	opts := webhook_sender.Options{
		Method:   settingValue("WAFWebhookMethod", constant.Custom),
		URL:      settingValue("WAFWebhookURL", ""),
		AuthType: settingValue("WAFWebhookAuthType", webhook_sender.AuthNone),
		Keyword:  settingValue("WAFWebhookKeyword", ""),
		Secret:   webhookSecretFromSetting(),
	}
	if opts.Method == "" {
		opts.Method = constant.Custom
	}
	if opts.AuthType == "" {
		opts.AuthType = webhook_sender.AuthNone
	}
	// 声明加签却拿不到密钥（密文解密失败 / EncryptKey 变更 / 密钥被清）：
	// 绝不能静默降级成无认证外发 —— 那等于把「配置坏了」变成「悄悄发出
	// 未签名告警」，接收端不强校验时伪造者也能发。直接停止外发并记 ERR，
	// 让管理员重新粘贴密钥；数据面拦截不受影响。
	if opts.AuthType == webhook_sender.AuthSign && opts.Secret == "" {
		if global.LOG != nil {
			global.LOG.Errorf("[waf] webhook signing is configured but the secret is unavailable; notifications are disabled until the secret is re-entered")
		}
		return opts, false
	}
	enabled := settingValue("WAFWebhookEnable", "false")
	return opts, (enabled == "true" || enabled == "enable") && opts.URL != ""
}

// pushWebhooks 将本轮拦截事件外发到配置的 Webhook（企业微信/钉钉/飞书/自定义）
// 发送失败仅记日志，不影响入库与请求
func (w WAFService) pushWebhooks(logs []model.WAFLog) {
	opts, ok := wafWebhookOptions()
	if !ok {
		return
	}
	go func() {
		for _, l := range logs {
			if l.Action != model.WAFActionDeny {
				continue
			}
			text := fmt.Sprintf("site: %s\nattack: %s\nip: %s\n%s %s\ndetail: %s",
				l.WebsiteName, l.AttackType, l.IP, l.Method, l.Path, l.Detail)
			payload, err := webhook_sender.BuildWebhookPayload(opts.Method,
				"[3panel WAF] 拦截事件", text, opts.KeywordPrefix())
			if err != nil {
				global.LOG.Errorf("[waf] build webhook payload failed: %v", err)
				return
			}
			if err := webhook_sender.SendWithOptions(opts, payload, nil); err != nil {
				global.LOG.Errorf("[waf] send webhook failed: %v", err)
				return
			}
		}
	}()
}

var wafNumRe = regexp.MustCompile(`^[0-9]+$`)

func toUint(v interface{}) uint {
	if f, ok := v.(float64); ok {
		return uint(f)
	}
	if s, ok := v.(string); ok && wafNumRe.MatchString(s) {
		n, _ := strconv.Atoi(s)
		return uint(n)
	}
	return 0
}

func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func toFloat(v interface{}) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

// statLogsTrend 按时间桶聚合趋势。
//
// 历史实现是把时间范围内的每一行日志 Select 到 Go 内存里再按天计数，
// 注释理由是「避免依赖特定数据库的日期函数」。代价是查询量随日志量线性增长：
// 一个月的高流量站点能轻松到百万行，直接把 agent 进程撑爆。
//
// 现在改成在 SQL 侧分组：日志表已有 created_at 索引，分组只扫索引不扫表体。
// 日期格式化用 SQLite 与 MySQL 都支持的 strftime（agent 固定跑 SQLite）。
func statLogsTrend(base *gorm.DB, req request.WAFLogSearch) ([]WAFStatItem, error) {
	format := "%Y-%m-%d"
	if req.TrendGranularity == "hour" {
		format = "%Y-%m-%d %H"
	}
	var rows []WAFStatItem
	// 注意 gorm 的链式条件不可复用：Group 会写进 statement，
	// 所以这里直接用传进来的 base（调用方每次都新建），不缓存。
	err := base.
		Select("strftime('" + format + "', created_at) as key, count(*) as count").
		Group("strftime('" + format + "', created_at)").
		Order("key asc").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []WAFStatItem{}
	}
	return rows, nil
}

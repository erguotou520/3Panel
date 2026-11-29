package service

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/3panel-dev/3panel/agent/app/dto/request"
	"github.com/3panel-dev/3panel/agent/app/model"
	"github.com/3panel-dev/3panel/agent/constant"
	"github.com/3panel-dev/3panel/agent/global"
	"github.com/3panel-dev/3panel/agent/utils/encrypt"
	wafutils "github.com/3panel-dev/3panel/agent/utils/waf"
	"github.com/3panel-dev/3panel/agent/utils/webhook_sender"
)

// ==================== P2-3: CSV 公式注入 ====================

func TestCSVCellFormulaInjection(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"=cmd", "=cmd", `"'=cmd"`},
		{"+1", "+1", `"'+1"`},
		{"@SUM", "@SUM(A1:A2)", `"'@SUM(A1:A2)"`},
		{"-1", "-1", `"'-1"`},
		{"tab prefix", "\t=1+1", "\"'\t=1+1\""},
		{"CR prefix", "\r=1+1", "\"'\r=1+1\""},
		{"leading space", "  =cmd", `"'  =cmd"`},
		{"leading tab", "\t@SUM(1)", "\"'\t@SUM(1)\""},
		{"normal value", "hello world", `"hello world"`},
		{"empty", "", `""`},
		{"contains quotes", `a"b`, `"a""b"`},
		{"dangerous with quotes", `=HYPERLINK("x")`, `"'=HYPERLINK(""x"")"`},
	}
	for _, c := range cases {
		if got := csvCell(c.in); got != c.want {
			t.Errorf("%s: csvCell(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestExportLogsCSVNeutralizesFormulaJSONUnaffected(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.Create(&model.WAFLog{
		WebsiteName: "a.com", IP: "1.1.1.1", Path: `=cmd|' /etc/passwd`,
		UserAgent: "+1", Detail: "@SUM(1)", DispositionRemark: "-2",
		Action: model.WAFActionDeny,
	}).Error; err != nil {
		t.Fatalf("seed log: %v", err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}

	// CSV：危险字段必须被前置单引号中和。
	_, data, err := svc.ExportLogs(request.WAFLogSearch{Format: "csv"})
	if err != nil {
		t.Fatalf("export csv: %v", err)
	}
	csv := string(data)
	for _, want := range []string{`"'=cmd|' /etc/passwd"`, `"'+1"`, `"'@SUM(1)"`, `"'-2"`} {
		if !strings.Contains(csv, want) {
			t.Errorf("CSV 缺少已中和的单元格 %q:\n%s", want, csv)
		}
	}
	// 普通值不该被误加单引号。
	if !strings.Contains(csv, `"a.com"`) || strings.Contains(csv, `"'a.com"`) {
		t.Errorf("普通单元格不应被加单引号:\n%s", csv)
	}

	// JSON 分支保持原值，不受 csvCell 影响。
	_, jdata, err := svc.ExportLogs(request.WAFLogSearch{Format: "json"})
	if err != nil {
		t.Fatalf("export json: %v", err)
	}
	var logs []model.WAFLog
	if err := json.Unmarshal(jdata, &logs); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("json len = %d, want 1", len(logs))
	}
	if logs[0].Detail != "@SUM(1)" || logs[0].Path != `=cmd|' /etc/passwd` {
		t.Errorf("JSON 分支必须保留原始值: %+v", logs[0])
	}
}

// ==================== P2-5: IngestLogs 流式读取 + .collecting 清理 ====================

// prepareIngestBuffer 在临时目录的 WAF 目录下写好待轮转的缓冲文件，返回其路径。
func prepareIngestBuffer(t *testing.T, content string) string {
	t.Helper()
	confDir, err := wafHostConfDir()
	if err != nil {
		t.Fatalf("wafHostConfDir: %v", err)
	}
	wafDir := wafutils.HostWAFDir(confDir)
	if err := os.MkdirAll(wafDir, 0o755); err != nil {
		t.Fatalf("mkdir waf dir: %v", err)
	}
	logPath := filepath.Join(wafDir, "waf_events.log")
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write buffer: %v", err)
	}
	return logPath
}

func setupIngestTestGlobals(t *testing.T) {
	t.Helper()
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}, &model.WAFIPListSetting{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	oldDataDir := global.Dir.DataDir
	global.Dir.DataDir = t.TempDir()
	t.Cleanup(func() { global.Dir.DataDir = oldDataDir })
}

func TestIngestLogsStreamsAndRemovesCollectingFile(t *testing.T) {
	setupIngestTestGlobals(t)
	lines := []string{
		`{"websiteId":1,"websiteName":"a.com","ip":"1.1.1.1","attackType":"sqli","action":"deny","method":"GET","path":"/login"}`,
		``,
		`{not-json`,
		`{"websiteId":2,"websiteName":"b.com","ip":"2.2.2.2","attackType":"xss","action":"deny","method":"POST","path":"/x"}`,
	}
	logPath := prepareIngestBuffer(t, strings.Join(lines, "\n")+"\n")

	WAFService{}.IngestLogs()

	var count int64
	if err := global.DB.Model(&model.WAFLog{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("ingested logs = %d, want 2", count)
	}
	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf(".collecting 必须被删除: %v", err)
	}
}

func TestIngestLogsKeepsCollectingFileOnDBFailure(t *testing.T) {
	setupIngestTestGlobals(t)
	logPath := prepareIngestBuffer(t, `{"ip":"1.1.1.1","action":"deny","websiteName":"a.com"}`+"\n")
	// 删掉日志表，强制 CreateInBatches 失败。
	if err := global.DB.Migrator().DropTable(&model.WAFLog{}); err != nil {
		t.Fatalf("drop logs table: %v", err)
	}

	WAFService{}.IngestLogs()

	// DB 写失败时整批必须保留，下一轮重试；删掉等于让这一分钟的攻击日志永久消失。
	if _, err := os.Stat(logPath + ".collecting"); os.IsNotExist(err) {
		t.Fatalf("DB 写失败时 .collecting 应保留以便重试")
	}
}

func TestIngestLogsRetriesLeftoverCollecting(t *testing.T) {
	setupIngestTestGlobals(t)
	logPath := prepareIngestBuffer(t, `{"ip":"9.9.9.9","action":"deny","websiteName":"stale.com"}`+"\n")
	// 模拟上一轮失败：主文件已轮转成 .collecting，主文件本身不存在。
	if err := os.Rename(logPath, logPath+".collecting"); err != nil {
		t.Fatalf("rename to collecting: %v", err)
	}
	// 本轮又有新事件写进主文件。
	if err := os.WriteFile(logPath, []byte(`{"ip":"8.8.8.8","action":"deny","websiteName":"new.com"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write new buffer: %v", err)
	}

	WAFService{}.IngestLogs()

	// 残留批次被优先消费，不能被新 rename 覆盖。
	var stale int64
	if err := global.DB.Model(&model.WAFLog{}).Where("ip = ?", "9.9.9.9").Count(&stale).Error; err != nil {
		t.Fatal(err)
	}
	if stale != 1 {
		t.Fatalf("残留 .collecting 未被重试入库, got %d", stale)
	}
	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf("成功入库后 .collecting 应被删除: %v", err)
	}
	// 主文件留待下一轮（本轮只消费残留批次），不能被静默丢弃。
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("本轮未消费的主文件应保留: %v", err)
	}
}

func TestIngestLogsBoundsOversizeFile(t *testing.T) {
	setupIngestTestGlobals(t)
	// 调低上限构造「大文件」，不必真写几十 MB。
	oldSize, oldEntries := wafIngestMaxFileSize, wafIngestMaxEntries
	wafIngestMaxFileSize, wafIngestMaxEntries = 256, 3
	t.Cleanup(func() { wafIngestMaxFileSize, wafIngestMaxEntries = oldSize, oldEntries })

	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString(`{"websiteId":1,"ip":"1.1.1.1","action":"deny","websiteName":"a.com"}`)
		b.WriteByte('\n')
	}
	logPath := prepareIngestBuffer(t, b.String())

	WAFService{}.IngestLogs()

	var count int64
	global.DB.Model(&model.WAFLog{}).Count(&count)
	if count > int64(wafIngestMaxEntries) {
		t.Fatalf("入库 %d 条，超过上限 %d（未做 OOM 保护）", count, wafIngestMaxEntries)
	}
	if count == 0 {
		t.Fatal("超限时应安全入库部分批次，而不是全部丢弃")
	}
	// 达到上限后剩余行必须写回 .collecting 供下一轮继续，不能被永久丢弃。
	remain, err := os.ReadFile(logPath + ".collecting")
	if err != nil {
		t.Fatalf("超限时应保留剩余日志: %v", err)
	}
	if len(remain) == 0 || len(remain) >= b.Len() {
		t.Fatalf("剩余日志长度不合理: %d (原始 %d)", len(remain), b.Len())
	}
	// 反复执行直到没有残片：验证剩余会逐步消费完，不会死循环或丢数据。
	for i := 0; i < 100; i++ {
		WAFService{}.IngestLogs()
		if _, statErr := os.Stat(logPath + ".collecting"); os.IsNotExist(statErr) {
			break
		}
	}
	var total int64
	global.DB.Model(&model.WAFLog{}).Count(&total)
	if total != 50 {
		t.Fatalf("剩余日志应全部入库, got %d / 50", total)
	}
}

func TestIngestLogsRejectsOverlongLine(t *testing.T) {
	setupIngestTestGlobals(t)
	oldLine := wafIngestMaxLineSize
	wafIngestMaxLineSize = 64
	t.Cleanup(func() { wafIngestMaxLineSize = oldLine })

	// 单行远超上限：丢弃这一行且不能写回（否则下一轮会无限重试同一行）。
	longLine := `{"detail":"` + strings.Repeat("A", 4096) + `"}` + "\n"
	logPath := prepareIngestBuffer(t, longLine)

	WAFService{}.IngestLogs()

	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf("单行超长时 .collecting 也必须被删除: %v", err)
	}
}

// ==================== P2-7: wafHostConfDir 尊重 WEBSITE_DIR ====================

func TestWAFHostConfDirRespectsWebsiteDir(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}); err != nil {
		t.Fatal(err)
	}
	oldDataDir := global.Dir.DataDir
	global.Dir.DataDir = "/opt/1panel/data"
	t.Cleanup(func() { global.Dir.DataDir = oldDataDir })

	if err := global.DB.Create(&model.Setting{Key: "WEBSITE_DIR", Value: "/data/wwwroot"}).Error; err != nil {
		t.Fatal(err)
	}
	got, err := wafHostConfDir()
	if err != nil || got != "/data/wwwroot" {
		t.Fatalf("wafHostConfDir 应尊重 WEBSITE_DIR, got %q err %v", got, err)
	}
}

func TestWAFHostConfDirFallsBackToDataDir(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}); err != nil {
		t.Fatal(err)
	}
	oldDataDir := global.Dir.DataDir
	global.Dir.DataDir = "/opt/1panel/data"
	t.Cleanup(func() { global.Dir.DataDir = oldDataDir })

	got, err := wafHostConfDir()
	if err != nil || got != "/opt/1panel/data/www" {
		t.Fatalf("无 WEBSITE_DIR 时应回退 DataDir/www, got %q err %v", got, err)
	}
}

// ==================== P2-12: Webhook 加签密钥加密入库 ====================

func setTestEncryptKey(t *testing.T) {
	t.Helper()
	old := global.CONF.Base.EncryptKey
	global.CONF.Base.EncryptKey = "test-encrypt-key-1234567890abcdef"
	t.Cleanup(func() { global.CONF.Base.EncryptKey = old })
}

func TestWebhookSecretEncryptedAtRest(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}); err != nil {
		t.Fatal(err)
	}
	setTestEncryptKey(t)

	const secret = "SEC0123456789abcdef-not-valid-base64"
	svc := WAFService{}
	if err := svc.UpdateWebhookSetting(request.WAFWebhookUpdate{
		Enable:   true,
		Method:   constant.DingTalk,
		URL:      "https://oapi.dingtalk.com/robot/send?access_token=x",
		AuthType: webhook_sender.AuthSign,
		Secret:   secret,
	}); err != nil {
		t.Fatalf("UpdateWebhookSetting: %v", err)
	}

	// 落库值必须是密文，不能是明文。
	var stored model.Setting
	if err := global.DB.Where("key = ?", "WAFWebhookSecret").First(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Value == "" || stored.Value == secret {
		t.Fatalf("密钥不应明文入库: %q", stored.Value)
	}
	if !strings.HasPrefix(stored.Value, wafWebhookSecretPrefix) {
		t.Fatalf("密文缺少版本前缀，无法与历史明文区分: %q", stored.Value)
	}
	plain, err := encrypt.StringDecrypt(strings.TrimPrefix(stored.Value, wafWebhookSecretPrefix))
	if err != nil || plain != secret {
		t.Fatalf("解密往返失败: plain=%q err=%v", plain, err)
	}

	// 读取侧（wafWebhookOptions / webhookOptionsFromRequest）应拿到明文。
	opts, _ := wafWebhookOptions()
	if opts.Secret != secret {
		t.Errorf("wafWebhookOptions Secret = %q, want %q", opts.Secret, secret)
	}
	gotOpts, err := webhookOptionsFromRequest(constant.DingTalk, "https://example.com/hook", webhook_sender.AuthSign, "", "")
	if err != nil || gotOpts.Secret != secret {
		t.Errorf("webhookOptionsFromRequest Secret = %q err = %v", gotOpts.Secret, err)
	}

	// GetWebhookSetting 仍只回 secretSet，不下发明文。
	res, err := svc.GetWebhookSetting()
	if err != nil {
		t.Fatal(err)
	}
	if res["secretSet"] != true {
		t.Errorf("secretSet 应为 true")
	}
	if _, leaked := res["secret"]; leaked {
		t.Error("GetWebhookSetting 不应下发 secret 明文字段")
	}
}

func TestWebhookSecretPlaintextHistoryCompatible(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}); err != nil {
		t.Fatal(err)
	}
	setTestEncryptKey(t)

	// 模拟升级前明文存储的值：含 '-'，不是合法 base64，解密必然失败。
	const legacy = "SEClegacy-plaintext-secret-xyz"
	if err := global.DB.Create(&model.Setting{Key: "WAFWebhookSecret", Value: legacy}).Error; err != nil {
		t.Fatal(err)
	}

	if got := webhookSecretFromSetting(); got != legacy {
		t.Fatalf("历史明文值应回退按明文使用, got %q", got)
	}
	opts, _ := wafWebhookOptions()
	if opts.Secret != legacy {
		t.Errorf("wafWebhookOptions 应兼容明文, got %q", opts.Secret)
	}
	gotOpts, err := webhookOptionsFromRequest(constant.DingTalk, "https://example.com/hook", webhook_sender.AuthSign, "", "")
	if err != nil || gotOpts.Secret != legacy {
		t.Errorf("webhookOptionsFromRequest 应兼容明文, Secret=%q err=%v", gotOpts.Secret, err)
	}
}

// ==================== P3-11: 误报不降级为整 IP 放行 ====================

func TestMarkFalsePositiveDoesNotAllowWholeIPOnUnquotablePath(t *testing.T) {
	setupWAFTestDB(t)
	// path 同时含单双引号 → quoteWAFExprValue 返回 false。
	log := model.WAFLog{
		WebsiteID: 1, IP: "6.6.6.6",
		Path:       `/p?a="x" and b='y'`,
		AttackType: "sqli", Action: model.WAFActionDeny,
	}
	if err := global.DB.Create(&log).Error; err != nil {
		t.Fatal(err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}

	err := svc.MarkFalsePositive(request.WAFFalsePositiveOp{LogID: log.ID})
	if err == nil {
		t.Fatal("path 同时含单双引号时应返回明确错误，而不是静默建整 IP 放行")
	}

	// 绝不能生成任何 allow 规则（尤其不能有 matchType=ip 的整 IP 放行）。
	var count int64
	global.DB.Model(&model.WAFRule{}).Count(&count)
	if count != 0 {
		t.Fatalf("不应生成任何规则，实际 %d 条", count)
	}
	// 日志也不该被标注为已处理，避免管理员误以为已加白。
	var got model.WAFLog
	global.DB.First(&got, log.ID)
	if got.FalsePositive {
		t.Fatal("操作失败时不应把日志标注为已处理")
	}
}

// ==================== P2-10: 订阅开关同步失败不吞错 ====================

func TestUpdateIPListSettingReturnsSyncError(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.WAFIPListSetting{}); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("sync failed")
	svc := WAFService{syncRulesFn: func() error { return wantErr }}

	err := svc.UpdateIPListSetting(model.WAFIPListSetting{Enabled: true, AutoUpdate: true})
	if !errors.Is(err, wantErr) {
		t.Fatalf("UpdateIPListSetting error = %v, want %v", err, wantErr)
	}
}

// ==================== P2-9c: 非法 matchValue 永不命中 ====================

func TestValidateRuleMatchValueRejectsInvalid(t *testing.T) {
	setupWAFTestDB(t)
	cases := []struct{ mt, mv string }{
		{"ip", "not-an-ip"},
		{"ip", "999.999.999.999"},
		{"ip", "1.2.3.4/33"},
		{"cidr", "1.2.3.4/24"}, // 主机位非零
		{"cidr", "garbage"},
		{"ip_group", "bad name!"},     // 非法组名
		{"ip_group", "missing-group"}, // 合法格式但组不存在
		{"geo", "CHINA"},
		{"geo", "1"},
		{"geo", ""},
		{"expr", ""},
		{`expr`, `ip in "1.2.3.4" ; drop`},  // 非法字符 ;
		{"expr", `(ip in "1.2.3.4"`},        // 括号不平衡
		{"expr", `ip in "1.2.3.4`},          // 引号不平衡
		{"expr", strings.Repeat("a", 1025)}, // 超长
	}
	for _, c := range cases {
		if err := validateRuleMatchValue(c.mt, c.mv); err == nil {
			t.Errorf("validateRuleMatchValue(%q, %q) 应被拒绝", c.mt, c.mv)
		}
	}

	// service 层真的拦住了（CreateRule / UpdateRule 都调用它）。
	svc := WAFService{syncRulesFn: func() error { return nil }}
	if err := svc.CreateRule(request.WAFRuleCreate{Name: "x", Scope: model.WAFScopeGlobal, MatchType: "ip", MatchValue: "not-an-ip", Action: "deny"}); err == nil {
		t.Error("CreateRule 非法 ip 应失败")
	}
	// 存量规则（matchValue 合法）改成非法 cidr：必须返回校验错误。
	// 注意 UpdateRule 现在先查库再校验，所以要先有条规则。
	existing := model.WAFRule{
		Name: "x", Scope: model.WAFScopeGlobal, Priority: 10,
		MatchType: "ip", MatchValue: "1.2.3.4", MatchOp: "exact",
		Action: model.WAFActionDeny, Enabled: true,
	}
	if err := global.DB.Create(&existing).Error; err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateRule(request.WAFRuleUpdate{ID: existing.ID, Name: "x", MatchType: "cidr", MatchValue: "bad", Action: "deny", Enabled: true}); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("UpdateRule 非法 cidr 应返回明确校验错误, got %v", err)
	}
}

func TestValidateRuleMatchValueAcceptsValid(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.Create(&model.WAFIPGroup{
		Name: "office", Scope: model.WAFScopeGlobal, Enabled: true, CIDRs: "1.2.3.4/32",
	}).Error; err != nil {
		t.Fatal(err)
	}
	cases := []struct{ mt, mv string }{
		{"ip", "1.2.3.4"},
		{"ip", "2001:db8::1"},
		{"ip", "::ffff:1.2.3.4"}, // IPv4-mapped
		{"cidr", "10.0.0.0/8"},
		{"cidr", "2001:db8::/32"},
		{"cidr", "1.2.3.4"}, // 裸 IP 也接受
		{"ip_group", "office"},
		{"geo", "CN"},
		{"geo", "CN,US,JP"},
		{"geo", "cn"}, // 数据面会 ToUpper
		{"expr", `ip in "6.6.6.6" and path eq "/checkout"`},         // 误报生成的表达式
		{"expr", `method in ["POST","PUT"] and ua contains "curl"`}, // 列表 + 括号
		{"path", "/admin"},
		{"ua", "curl"},
	}
	for _, c := range cases {
		if err := validateRuleMatchValue(c.mt, c.mv); err != nil {
			t.Errorf("validateRuleMatchValue(%q, %q) 应通过: %v", c.mt, c.mv, err)
		}
	}

	// 合法规则（含 IPv6）仍能经 service 层创建。
	svc := WAFService{syncRulesFn: func() error { return nil }}
	if err := svc.CreateRule(request.WAFRuleCreate{Name: "ok", Scope: model.WAFScopeGlobal, MatchType: "ip", MatchValue: "2001:db8::1", Action: "deny"}); err != nil {
		t.Errorf("合法 IPv6 规则应能创建: %v", err)
	}
}

// ==================== 2026-11-28: allow 可伪造维度 / 无 path 加白 ====================

// allow 规则命中后跳过全部后续检测，所以它的匹配维度必须是客户端无法伪造的。
// UA / Referer / Cookie / Header 都由客户端完全控制，攻击者伪造一个浏览器 UA
// 就能拿到白名单通行证。
func TestValidateAllowMatchTypeRejectsForgeableDimensions(t *testing.T) {
	cases := []struct {
		action  string
		mt      string
		wantErr bool
	}{
		{model.WAFActionAllow, "ua", true},
		{model.WAFActionAllow, "referer", true},
		{model.WAFActionAllow, "cookie", true},
		{model.WAFActionAllow, "header", true},
		{model.WAFActionAllow, "method", true},
		{model.WAFActionAllow, "ip", false},
		{model.WAFActionAllow, "cidr", false},
		{model.WAFActionAllow, "ip_group", false},
		{model.WAFActionAllow, "geo", false},
		{model.WAFActionAllow, "path", false},
		{model.WAFActionAllow, "expr", false},
		// deny/log 用这些维度没有风险：伪造只会增加被拦的概率。
		{model.WAFActionDeny, "ua", false},
		{model.WAFActionDeny, "method", false},
		{model.WAFActionLog, "cookie", false},
		{"challenge", "header", false},
	}
	for _, c := range cases {
		err := validateAllowMatchType(c.action, c.mt)
		if c.wantErr && err == nil {
			t.Errorf("%s + %s 应被拒绝，实际通过", c.action, c.mt)
		}
		if !c.wantErr && err != nil {
			t.Errorf("%s + %s 不应被拒绝: %v", c.action, c.mt, err)
		}
	}
}

func TestCreateRuleRejectsAllowWithForgeableDimension(t *testing.T) {
	setupWAFTestDB(t)
	svc := WAFService{syncRulesFn: func() error { return nil }}
	err := svc.CreateRule(request.WAFRuleCreate{
		Name: "forged-ua", Scope: model.WAFScopeGlobal,
		MatchType: "ua", MatchValue: "Mozilla", MatchOp: "contains",
		Action: model.WAFActionAllow,
	})
	if err == nil {
		t.Fatal("allow + ua 应被拒绝，否则伪造 UA 即可绕过全部检测")
	}
	var count int64
	global.DB.Model(&model.WAFRule{}).Count(&count)
	if count != 0 {
		t.Fatalf("被拒的规则不应落库，实际 %d 条", count)
	}
}

// 存量 allow + 可伪造维度规则必须仍可编辑其它字段，否则升级后老规则无法维护。
func TestUpdateRuleKeepsLegacyAllowRuleEditable(t *testing.T) {
	setupWAFTestDB(t)
	legacy := model.WAFRule{
		Name: "legacy", Scope: model.WAFScopeGlobal, Priority: 10,
		MatchType: "ua", MatchValue: "Mozilla", MatchOp: "contains",
		Action: model.WAFActionAllow, Enabled: true,
	}
	if err := global.DB.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}

	if err := svc.UpdateRule(request.WAFRuleUpdate{
		ID: legacy.ID, Name: "legacy", Priority: 10,
		MatchType: "ua", MatchValue: "Mozilla", MatchOp: "contains",
		Action: model.WAFActionAllow, Enabled: true, Remark: "edited",
	}); err != nil {
		t.Fatalf("存量 allow+ua 改备注不应被拒: %v", err)
	}

	// 把 deny+ua 改成 allow+ua：必须拒绝，否则就是绕过限制的后门。
	other := model.WAFRule{
		Name: "deny-ua", Scope: model.WAFScopeGlobal, Priority: 20,
		MatchType: "ua", MatchValue: "curl", MatchOp: "contains",
		Action: model.WAFActionDeny, Enabled: true,
	}
	if err := global.DB.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	err := svc.UpdateRule(request.WAFRuleUpdate{
		ID: other.ID, Name: "deny-ua", Priority: 20,
		MatchType: "ua", MatchValue: "curl", MatchOp: "contains",
		Action: model.WAFActionAllow, Enabled: true,
	})
	if err == nil {
		t.Fatal("deny+ua 改成 allow+ua 应被拒绝")
	}
}

func TestMarkFalsePositiveRejectsEmptyPath(t *testing.T) {
	setupWAFTestDB(t)
	log := model.WAFLog{
		WebsiteID: 1, IP: "7.7.7.7", Path: "",
		AttackType: "sqli", Action: model.WAFActionDeny,
	}
	if err := global.DB.Create(&log).Error; err != nil {
		t.Fatal(err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}

	if err := svc.MarkFalsePositive(request.WAFFalsePositiveOp{LogID: log.ID}); err == nil {
		t.Fatal("日志无 path 时不应把整个 IP 放行")
	}
	var count int64
	global.DB.Model(&model.WAFRule{}).Count(&count)
	if count != 0 {
		t.Fatalf("不应生成任何规则，实际 %d 条", count)
	}
	var got model.WAFLog
	global.DB.First(&got, log.ID)
	if got.FalsePositive {
		t.Fatal("操作失败时不应把日志标注为已处理")
	}
}

// redirect 动作的目标地址会原样写进 Location 响应头，必须只接受 http(s)
// 绝对地址或站内路径，并拒绝控制字符。
func TestValidateWAFRedirectURL(t *testing.T) {
	valid := []string{
		"https://example.com/a?b=1",
		"http://example.com",
		"/notice",
		"/a/b?c=d",
	}
	for _, target := range valid {
		if err := validateWAFRedirectURL(model.WAFActionRedirect, target); err != nil {
			t.Errorf("合法目标 %q 被拒: %v", target, err)
		}
	}
	invalid := []string{
		"", "example.com", "//evil.test/x", "javascript:alert(1)",
		"data:text/html,x", "https://a.test/\r\nX-Evil: 1", "/a b",
		// 浏览器把 \ 规范化为 /，`/\evil.test/x` 等价于 `//evil.test/x`。
		`/\evil.test/x`, `https://a.test/a\b`,
		// 绝对地址必须含 host、不能带 userinfo（@ 钓鱼），端口越界也要拒。
		"http://", "https://", "https://trusted.example.com@evil.com/",
		"https://a.test:99999/",
	}
	for _, target := range invalid {
		if err := validateWAFRedirectURL(model.WAFActionRedirect, target); err == nil {
			t.Errorf("非法目标 %q 应被拒绝", target)
		}
	}
	// 非 redirect 动作忽略该字段，避免历史残留值导致规则无法保存。
	if err := validateWAFRedirectURL(model.WAFActionDeny, "javascript:alert(1)"); err != nil {
		t.Errorf("非 redirect 动作不应校验 redirectUrl: %v", err)
	}
}

func TestCreateRuleRedirectRequiresValidTarget(t *testing.T) {
	setupWAFTestDB(t)
	svc := WAFService{syncRulesFn: func() error { return nil }}

	if err := svc.CreateRule(request.WAFRuleCreate{
		Name: "no-target", Scope: model.WAFScopeGlobal, MatchType: "path",
		MatchValue: "/go", MatchOp: "exact", Action: model.WAFActionRedirect,
	}); err == nil {
		t.Fatal("redirect 规则缺 redirectUrl 应被拒绝")
	}

	if err := svc.CreateRule(request.WAFRuleCreate{
		Name: "to-login", Scope: model.WAFScopeGlobal, MatchType: "path",
		MatchValue: "/go", MatchOp: "exact", Action: model.WAFActionRedirect,
		RedirectURL: "https://example.com/login",
	}); err != nil {
		t.Fatalf("合法 redirect 规则应能创建: %v", err)
	}
	var rule model.WAFRule
	if err := global.DB.First(&rule).Error; err != nil {
		t.Fatal(err)
	}
	if rule.RedirectURL != "https://example.com/login" {
		t.Fatalf("redirectUrl 未落库: %q", rule.RedirectURL)
	}
}

// 存量规则的 matchValue 可能已不满足新校验（引用的 IP 组被删/改名、旧格式 CIDR）。
// 这类规则只改备注或优先级时必须能保存，否则升级后连维护都做不了。
func TestUpdateRuleAllowsEditingLegacyInvalidMatchValue(t *testing.T) {
	setupWAFTestDB(t)
	legacy := model.WAFRule{
		Name: "legacy", Scope: model.WAFScopeGlobal, Priority: 10,
		MatchType: "ip_group", MatchValue: "deleted-group", MatchOp: "exact",
		Action: model.WAFActionDeny, Enabled: true,
	}
	if err := global.DB.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}

	// 匹配条件未变：允许改备注/优先级。
	if err := svc.UpdateRule(request.WAFRuleUpdate{
		ID: legacy.ID, Name: "legacy-renamed", Priority: 20,
		MatchType: "ip_group", MatchValue: "deleted-group", MatchOp: "exact",
		Action: model.WAFActionDeny, Enabled: true, Remark: "checked",
	}); err != nil {
		t.Fatalf("匹配条件未变时应允许编辑: %v", err)
	}

	// 改了 matchValue 且新值非法：必须拒绝。
	if err := svc.UpdateRule(request.WAFRuleUpdate{
		ID: legacy.ID, Name: "legacy-renamed", Priority: 20,
		MatchType: "ip_group", MatchValue: "another-missing-group", MatchOp: "exact",
		Action: model.WAFActionDeny, Enabled: true,
	}); err == nil {
		t.Fatal("改成不存在的 IP 组应被拒绝")
	}
}

// ==================== 第二轮复核：allow / 误报 / redirect / expr 补强 ====================

// allow + expr 可以表达与 UA/Referer/Cookie/Method 等价的条件，只按
// matchType 拉黑名单会被轻松绕过；误报加白内部生成的 expr（只含 ip/path）
// 必须仍能正常创建。
func TestValidateAllowRuleRejectsForgeableExpr(t *testing.T) {
	cases := []struct {
		expr    string
		wantErr bool
	}{
		{`ip in "6.6.6.6" and path eq "/checkout"`, false},
		{`path eq "/health" and ip in "1.2.3.4"`, false},
		{`ua contains "Mozilla"`, true},
		{`method eq "GET" and path eq "/x"`, true},
		{`referer contains "trusted" or cookie eq "ok"`, true},
	}
	for _, c := range cases {
		err := validateAllowRule(model.WAFActionAllow, "expr", c.expr)
		if (err != nil) != c.wantErr {
			t.Errorf("validateAllowRule(expr=%q) err=%v, wantErr=%v", c.expr, err, c.wantErr)
		}
	}
	// deny 用同样的维度没有风险：伪造只会增加被拦概率。
	if err := validateAllowRule(model.WAFActionDeny, "expr", `ua contains "curl"`); err != nil {
		t.Errorf("deny + expr 不应被拒: %v", err)
	}
}

func TestCreateRuleRejectsAllowWithForgeableExprOrMethod(t *testing.T) {
	setupWAFTestDB(t)
	svc := WAFService{syncRulesFn: func() error { return nil }}
	for _, tc := range []struct{ mt, mv string }{
		{"method", "GET"},
		{"expr", `ua contains "Mozilla"`},
	} {
		if err := svc.CreateRule(request.WAFRuleCreate{
			Name: "bypass", Scope: model.WAFScopeGlobal,
			MatchType: tc.mt, MatchValue: tc.mv, MatchOp: "exact",
			Action: model.WAFActionAllow,
		}); err == nil {
			t.Errorf("allow + %s 应被拒绝，否则可绕过可伪造维度限制", tc.mt)
		}
	}
	var count int64
	global.DB.Model(&model.WAFRule{}).Count(&count)
	if count != 0 {
		t.Fatalf("被拒的规则不应落库, got %d", count)
	}
}

func TestMarkFalsePositiveRejectsEmptyIP(t *testing.T) {
	setupWAFTestDB(t)
	log := model.WAFLog{
		WebsiteID: 1, IP: "", Path: "/api/foo",
		AttackType: "sqli", Action: model.WAFActionDeny,
	}
	if err := global.DB.Create(&log).Error; err != nil {
		t.Fatal(err)
	}
	svc := WAFService{syncRulesFn: func() error { return nil }}
	if err := svc.MarkFalsePositive(request.WAFFalsePositiveOp{LogID: log.ID}); err == nil {
		t.Fatal("日志无 IP 时不应生成 path-only 放行规则（会对所有访客关闭防护）")
	}
	var count int64
	global.DB.Model(&model.WAFRule{}).Count(&count)
	if count != 0 {
		t.Fatalf("不应生成任何规则, got %d", count)
	}
}

// 非 redirect 动作不应把未校验的 redirectUrl 落库。
func TestNonRedirectRuleDoesNotPersistRedirectURL(t *testing.T) {
	setupWAFTestDB(t)
	svc := WAFService{syncRulesFn: func() error { return nil }}
	if err := svc.CreateRule(request.WAFRuleCreate{
		Name: "deny-with-junk", Scope: model.WAFScopeGlobal,
		MatchType: "path", MatchValue: "/x", MatchOp: "exact",
		Action: model.WAFActionDeny, RedirectURL: "javascript:alert(1)",
	}); err != nil {
		t.Fatalf("非 redirect 规则不应因残留值被拒: %v", err)
	}
	var rule model.WAFRule
	if err := global.DB.First(&rule).Error; err != nil {
		t.Fatal(err)
	}
	if rule.RedirectURL != "" {
		t.Fatalf("非 redirect 规则的 redirectUrl 应清空, got %q", rule.RedirectURL)
	}
}

// Lua 的 tokenize 要求 word 以 [%a_] 开头，Go 侧不能放行数字/点开头。
func TestValidateWAFExprRejectsInvalidWordStart(t *testing.T) {
	for _, expr := range []string{`1abc eq "x"`, `.foo eq "x"`} {
		if err := validateWAFExpr(expr); err == nil {
			t.Errorf("validateWAFExpr(%q) 应拒绝（Lua tokenize 会返回 nil）", expr)
		}
	}
	if err := validateWAFExpr(`ip in "1.2.3.4" and path eq "/x"`); err != nil {
		t.Errorf("合法误报表达式不应被拒: %v", err)
	}
}

// 禁用的 IP 组不会被导出到 rules.json，引用它等于「保存成功但永不命中」。
func TestValidateRuleMatchValueRejectsDisabledIPGroup(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.Create(&model.WAFIPGroup{
		Name: "disabled", Scope: model.WAFScopeGlobal, CIDRs: "1.2.3.4/32",
	}).Error; err != nil {
		t.Fatal(err)
	}
	// Enabled 字段带 gorm default:true，INSERT 时零值 false 会被默认值覆盖，
	// 必须显式 UPDATE 才能构造出「禁用组」。
	if err := global.DB.Model(&model.WAFIPGroup{}).Where("name = ?", "disabled").
		Update("enabled", false).Error; err != nil {
		t.Fatal(err)
	}
	if err := validateRuleMatchValue("ip_group", "disabled"); err == nil {
		t.Fatal("引用被禁用的 IP 组应被拒绝")
	}
}

// ==================== 第三轮复核：残片写入失败 / 超长行 / 解密失败 ====================

// 残片文件无法创建时，绝不能落到「删除整批」分支：完整 .collecting 必须保留。
func TestIngestLogsKeepsWholeBatchWhenRemainderDirBlocked(t *testing.T) {
	setupIngestTestGlobals(t)
	oldEntries := wafIngestMaxEntries
	wafIngestMaxEntries = 3
	t.Cleanup(func() { wafIngestMaxEntries = oldEntries })

	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString(`{"websiteId":1,"ip":"1.1.1.1","action":"deny"}`)
		b.WriteByte('\n')
	}
	original := b.String()
	logPath := prepareIngestBuffer(t, original)

	// 把 .collecting.remain 占成一个目录，使 os.OpenFile 失败。
	remainDir := logPath + ".collecting.remain"
	if err := os.MkdirAll(remainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(remainDir) })

	WAFService{}.IngestLogs()

	got, err := os.ReadFile(logPath + ".collecting")
	if err != nil {
		t.Fatalf("残片写入失败时应保留完整 .collecting: %v", err)
	}
	if string(got) != original {
		t.Fatalf("完整批次被改写: got %d bytes, want %d", len(got), len(original))
	}
}

// 超长行被丢弃后，其后的合法行仍要正常入库（且不会把整行读进内存）。
func TestIngestLogsOverlongLineDoesNotSwallowFollowingLines(t *testing.T) {
	setupIngestTestGlobals(t)
	oldLine := wafIngestMaxLineSize
	wafIngestMaxLineSize = 64
	t.Cleanup(func() { wafIngestMaxLineSize = oldLine })

	var b strings.Builder
	b.WriteString(`{"detail":"` + strings.Repeat("A", 4096) + `"}` + "\n")
	for i := 0; i < 3; i++ {
		b.WriteString(`{"websiteId":1,"ip":"1.1.1.1","action":"deny"}`)
		b.WriteByte('\n')
	}
	logPath := prepareIngestBuffer(t, b.String())

	WAFService{}.IngestLogs()

	var count int64
	global.DB.Model(&model.WAFLog{}).Count(&count)
	if count != 3 {
		t.Fatalf("超长行之后的合法日志应全部入库, got %d / 3", count)
	}
	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf("无剩余时 .collecting 应被删除: %v", err)
	}
}

// 加签密钥解密失败时不能静默降级成无认证外发，且设置页应显示「未设置」。
func TestWebhookSignSecretUnavailableDisablesNotifications(t *testing.T) {
	setupWAFTestDB(t)
	if err := global.DB.AutoMigrate(&model.Setting{}); err != nil {
		t.Fatal(err)
	}
	setTestEncryptKey(t)
	settings := map[string]string{
		"WAFWebhookSecret":   wafWebhookSecretPrefix + "ciphertext-that-cannot-be-decrypted",
		"WAFWebhookAuthType": webhook_sender.AuthSign,
		"WAFWebhookEnable":   "true",
		"WAFWebhookURL":      "https://example.com/hook",
		"WAFWebhookMethod":   constant.Custom,
	}
	for k, v := range settings {
		if err := global.DB.Create(&model.Setting{Key: k, Value: v}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if got := webhookSecretFromSetting(); got != "" {
		t.Fatalf("解密失败时应返回空串而不是密文原文, got %q", got)
	}
	if _, ok := wafWebhookOptions(); ok {
		t.Fatal("加签密钥不可用时不应外发（不能降级成无认证）")
	}
	res, err := (WAFService{}).GetWebhookSetting()
	if err != nil {
		t.Fatal(err)
	}
	if res["secretSet"] != false {
		t.Fatalf("解密失败时 secretSet 应为 false, got %v", res["secretSet"])
	}
}

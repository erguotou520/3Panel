package waf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/3panel-dev/3panel/agent/app/model"
)

func TestExportRulesScopesAndPriority(t *testing.T) {
	dir := t.TempDir()
	expired := time.Now().Add(-time.Hour)
	rules := []model.WAFRule{
		{BaseModel: model.BaseModel{ID: 1}, Name: "g1", Scope: model.WAFScopeGlobal, Priority: 50, MatchType: "ip", MatchValue: "1.2.3.4", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true},
		{BaseModel: model.BaseModel{ID: 2}, Name: "g0", Scope: model.WAFScopeGlobal, Priority: 10, MatchType: "path", MatchValue: "/admin", MatchOp: "prefix", Action: model.WAFActionDeny, Enabled: true},
		{BaseModel: model.BaseModel{ID: 3}, Name: "s1", Scope: model.WAFScopeSite, WebsiteID: 7, Priority: 20, MatchType: "ua", MatchValue: "curl", MatchOp: "contains", Action: model.WAFActionDeny, Enabled: true, ExpiresAt: &expired},
		{BaseModel: model.BaseModel{ID: 4}, Name: "disabled", Scope: model.WAFScopeGlobal, Priority: 5, MatchType: "ip", MatchValue: "9.9.9.9", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: false},
		{BaseModel: model.BaseModel{ID: 5}, Name: "site-method", Scope: model.WAFScopeSite, WebsiteID: 7, Priority: 30, MatchType: "method", MatchValue: "DELETE", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true},
	}
	ccs := []model.WAFCCConfig{
		{WebsiteID: 7, Limit: 100, Window: 60, Action: model.WAFActionDeny, Enabled: true},
		{WebsiteID: 8, Limit: 0, Window: 60, Action: model.WAFActionDeny, Enabled: true},   // limit=0 不导出
		{WebsiteID: 9, Limit: 50, Window: 60, Action: model.WAFActionDeny, Enabled: false}, // 禁用不导出
	}
	opts := []model.WAFOption{
		{WebsiteID: 7, BotEnabled: true, AllowGoodBots: true, BlockBadBots: true, ProbeEnabled: true, ProbeMaxURIs: 60, ProbeWindow: 60, ProbeMaxRPS: 120},
		{WebsiteID: 10, BotEnabled: false, ProbeEnabled: false}, // 全关不导出
	}

	if err := ExportRules(rules, ccs, opts, map[uint]bool{7: true, 11: false}, dir, true); err != nil {
		t.Fatalf("ExportRules: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(HostWAFDir(dir), "rules.json"))
	if err != nil {
		t.Fatalf("read rules.json: %v", err)
	}
	var got exportedRules
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	// 可安全预编译的 exact 规则进入映射；禁用、TTL 和非 exact 规则保留在慢路径。
	if len(got.Global.Rules) != 2 {
		t.Fatalf("global residual rules count = %d, want 2", len(got.Global.Rules))
	}
	if got.Global.Rules[0].Name != "disabled" || got.Global.Rules[1].Name != "g0" {
		t.Fatalf("global rules not sorted by priority: %+v", got.Global.Rules)
	}
	if got.Global.Compiled.IP["1.2.3.4"].Name != "g1" {
		t.Fatalf("global exact IP not compiled: %+v", got.Global.Compiled.IP)
	}
	// 站点名单 + CC + Bot + Probe
	site, ok := got.Sites["7"]
	if !ok {
		t.Fatalf("site 7 missing, sites=%v", got.Sites)
	}
	if len(site.Rules) != 1 || site.Rules[0].Name != "s1" {
		t.Fatalf("site rules wrong: %+v", site.Rules)
	}
	if site.Compiled.Method["DELETE"].Name != "site-method" {
		t.Fatalf("site exact method not compiled: %+v", site.Compiled.Method)
	}
	if !site.Enabled || got.Sites["11"].Enabled {
		t.Fatalf("site enabled state wrong: site7=%v site11=%v", site.Enabled, got.Sites["11"].Enabled)
	}
	if site.CC == nil || site.CC.Limit != 100 {
		t.Fatalf("site cc wrong: %+v", site.CC)
	}
	if site.Bot == nil || !site.Bot.AllowGoodBots {
		t.Fatalf("site bot wrong: %+v", site.Bot)
	}
	if site.Probe == nil || site.Probe.MaxURIs != 60 {
		t.Fatalf("site probe wrong: %+v", site.Probe)
	}
	if _, ok := got.Sites["8"]; ok {
		t.Fatalf("site 8 (limit=0) should not be exported")
	}
	if _, ok := got.Sites["9"]; ok {
		t.Fatalf("site 9 (disabled) should not be exported")
	}
	if _, ok := got.Sites["10"]; ok {
		t.Fatalf("site 10 (all options off) should not be exported")
	}
	// 过期时间透传（数据面惰性判断）
	if site.Rules[0].ExpiresAt == nil {
		t.Fatalf("expires_at lost")
	}
}

func TestCompiledRuleConflictUsesAllowThenPriority(t *testing.T) {
	compiled := newCompiledRuleSet()
	deny := ruleDTO{ID: 1, Name: "deny", Priority: 1, MatchType: "path", MatchValue: "/health", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true}
	allow := ruleDTO{ID: 2, Name: "allow", Priority: 99, MatchType: "path", MatchValue: "/health", MatchOp: "exact", Action: model.WAFActionAllow, Enabled: true}
	if !compiled.add(deny) || !compiled.add(allow) {
		t.Fatal("eligible exact rules were not compiled")
	}
	if got := compiled.Path["/health"]; got.Name != "allow" {
		t.Fatalf("allow must win duplicate exact key, got %+v", got)
	}

	compiled = newCompiledRuleSet()
	high := ruleDTO{ID: 3, Name: "priority-50", Priority: 50, MatchType: "ua", MatchValue: "scanner", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true}
	low := ruleDTO{ID: 4, Name: "priority-10", Priority: 10, MatchType: "ua", MatchValue: "scanner", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true}
	compiled.add(high)
	compiled.add(low)
	if got := compiled.UA["scanner"]; got.Name != "priority-10" {
		t.Fatalf("smaller priority must win duplicate exact key, got %+v", got)
	}
}

func TestDeployLuaModules(t *testing.T) {
	if WAFDir != "/www/waf" {
		t.Fatalf("WAFDir = %q, managed OpenResty only mounts website data at /www", WAFDir)
	}
	dir := t.TempDir()
	files, err := LuaFiles()
	if err != nil {
		t.Fatalf("LuaFiles: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no lua files embedded")
	}
	for name := range files {
		if name == "access.lua" {
			goto found
		}
	}
	t.Fatalf("access.lua not embedded")
found:
	if err := DeployLuaModules(files, dir); err != nil {
		t.Fatalf("DeployLuaModules: %v", err)
	}
	for name := range files {
		if _, err := os.Stat(filepath.Join(HostWAFDir(dir), name)); err != nil {
			t.Fatalf("deployed file %s missing: %v", name, err)
		}
	}
}

// TestExportIPListFlag 确认订阅开关被如实写入 rules.json。
// 数据面靠这个字段决定是否查名单，漏写等于开关失灵。
func TestExportIPListFlag(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		dir := t.TempDir()
		if err := ExportRules(nil, nil, nil, map[uint]bool{1: true}, dir, enabled); err != nil {
			t.Fatalf("ExportRules(enabled=%v): %v", enabled, err)
		}
		raw, err := os.ReadFile(filepath.Join(HostWAFDir(dir), "rules.json"))
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Global struct {
				IPListEnabled bool `json:"ipListEnabled"`
			} `json:"global"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Global.IPListEnabled != enabled {
			t.Errorf("ipListEnabled = %v, want %v", got.Global.IPListEnabled, enabled)
		}
	}
}

// TestExportRulesDoesNotCreateUnknownSites 锁定一个会造成"规则反而关掉站点 WAF"的 bug：
// CC / Bot / Probe / 站点名单在 data.Sites 里找不到对应 key 时，原实现直接对零值
// siteEntry 赋值再回写，于是凭空造出一个 enabled=false 的站点条目 ——
// Lua 的 site_enabled() 读到的就是 false，那个站点的 WAF 被彻底关掉。
func TestExportRulesDoesNotCreateUnknownSites(t *testing.T) {
	dir := t.TempDir()
	// 全部指向不存在的 website 99（enabledSites 只给了 1 和 7）
	ccs := []model.WAFCCConfig{
		{WebsiteID: 99, Limit: 100, Window: 60, Action: model.WAFActionDeny, Enabled: true},
	}
	opts := []model.WAFOption{
		{WebsiteID: 98, BotEnabled: true, ProbeEnabled: true, ProbeMaxURIs: 60, ProbeWindow: 60, ProbeMaxRPS: 120},
	}
	rules := []model.WAFRule{
		{BaseModel: model.BaseModel{ID: 1}, Name: "orphan", Scope: model.WAFScopeSite, WebsiteID: 97,
			Priority: 10, MatchType: "ip", MatchValue: "1.2.3.4", MatchOp: "exact",
			Action: model.WAFActionDeny, Enabled: true},
	}

	if err := ExportRules(rules, ccs, opts, map[uint]bool{1: true, 7: false}, dir, false); err != nil {
		t.Fatalf("ExportRules: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(HostWAFDir(dir), "rules.json"))
	if err != nil {
		t.Fatalf("read rules.json: %v", err)
	}
	var got exportedRules
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, id := range []string{"97", "98", "99"} {
		if site, ok := got.Sites[id]; ok {
			t.Errorf("site %s must not be created by an unrelated rule/config, got %+v", id, site)
		}
	}
	// 已存在的站点不能被这些孤儿配置影响
	if site, ok := got.Sites["1"]; !ok || !site.Enabled {
		t.Errorf("site 1 must stay enabled, got %+v (present=%v)", site, ok)
	}
	if site, ok := got.Sites["7"]; !ok || site.Enabled {
		t.Errorf("site 7 must keep enabled=false, got %+v (present=%v)", site, ok)
	}
}

// TestCompiledIPNormalized 锁定 P1-6：编译表（快速路径）的 IP 键必须是
// 规范形式。数据面用 remote_addr 查表，而 remote_addr 是规范形式：
// IPv4-mapped 的 ::ffff:1.2.3.4 会写成 1.2.3.4，IPv6 是小写压缩形式。
// 若把用户原文直接当键，`::ffff:1.2.3.4` / `2001:DB8::1` 这类规则
// 放进表里永远查不到 —— 界面显示已启用，实际被静默跳过。
func TestCompiledIPNormalized(t *testing.T) {
	compiled := newCompiledRuleSet()
	cases := []struct {
		value string
		want  string
	}{
		{"::ffff:1.2.3.4", "1.2.3.4"},
		{"::FFFF:102:304", "1.2.3.4"},
		{" 1.2.3.5 ", "1.2.3.5"},
		{"2001:DB8::1", "2001:db8::1"},
		{"2001:DB8:0:0:0:0:0:0/128", ""}, // 带掩码的不是裸 IP，不进表
	}
	for _, c := range cases {
		r := ruleDTO{ID: 1, Name: "r", Priority: 1, MatchType: "ip", MatchValue: c.value, MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true}
		got := compiled.add(r)
		if c.want == "" {
			if got {
				t.Errorf("add(%q) 应当失败并退回慢速表", c.value)
			}
			continue
		}
		if !got {
			t.Errorf("add(%q) 应当成功", c.value)
			continue
		}
		if _, ok := compiled.IP[c.want]; !ok {
			t.Errorf("add(%q) 后缺少规范键 %q，实际键集合 %v", c.value, c.want, keysOf(compiled.IP))
		}
	}
	// 原文键不能残留：残留一份就说明归一化没做彻底。
	for _, raw := range []string{"::ffff:1.2.3.4", "2001:DB8::1", " 1.2.3.5 "} {
		if _, ok := compiled.IP[raw]; ok {
			t.Errorf("编译表里不应存在原文键 %q", raw)
		}
	}
	// 解析失败与带 zone 的地址都必须退回慢速表。
	for _, bad := range []string{"not-an-ip", "fe80::1%eth0", ""} {
		r := ruleDTO{ID: 2, Name: "bad", Priority: 2, MatchType: "ip", MatchValue: bad, MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true}
		if compiled.add(r) {
			t.Errorf("add(%q) 应当失败并退回慢速表", bad)
		}
	}
}

// TestExportRulesNormalizesCompiledIPKeys 从 rules.json 层面确认键已归一化，
// 并且无法预编译的 IP 规则仍留在慢速列表里（不能丢规则）。
func TestExportRulesNormalizesCompiledIPKeys(t *testing.T) {
	dir := t.TempDir()
	rules := []model.WAFRule{
		{BaseModel: model.BaseModel{ID: 1}, Name: "mapped", Scope: model.WAFScopeGlobal, Priority: 10, MatchType: "ip", MatchValue: "::ffff:1.2.3.4", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true},
		{BaseModel: model.BaseModel{ID: 2}, Name: "upper-v6", Scope: model.WAFScopeGlobal, Priority: 20, MatchType: "ip", MatchValue: "2001:DB8::1", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true},
		{BaseModel: model.BaseModel{ID: 3}, Name: "invalid", Scope: model.WAFScopeGlobal, Priority: 30, MatchType: "ip", MatchValue: "not-an-ip", MatchOp: "exact", Action: model.WAFActionDeny, Enabled: true},
	}
	if err := ExportRules(rules, nil, nil, map[uint]bool{1: true}, dir, false); err != nil {
		t.Fatalf("ExportRules: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(HostWAFDir(dir), "rules.json"))
	if err != nil {
		t.Fatalf("read rules.json: %v", err)
	}
	var got exportedRules
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, want := range []string{"1.2.3.4", "2001:db8::1"} {
		if got.Global.Compiled.IP[want].Name == "" {
			t.Errorf("compiled.ip 缺少规范键 %q，实际 %v", want, keysOf(got.Global.Compiled.IP))
		}
	}
	if len(got.Global.Compiled.IP) != 2 {
		t.Errorf("compiled.ip 条目数 = %d，want 2 (%v)", len(got.Global.Compiled.IP), keysOf(got.Global.Compiled.IP))
	}
	// 解析失败的规则必须仍在慢速列表，不能被吞掉。
	if len(got.Global.Rules) != 1 || got.Global.Rules[0].Name != "invalid" {
		t.Errorf("无法预编译的 IP 规则应留在慢速列表，实际 %+v", got.Global.Rules)
	}
}

func keysOf(m map[string]ruleDTO) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// redirect 规则必须把目标地址导出到 rules.json，否则数据面拿不到 Location。
func TestExportRulesCarriesRedirectURL(t *testing.T) {
	dir := t.TempDir()
	rules := []model.WAFRule{
		{
			BaseModel: model.BaseModel{ID: 1}, Name: "to-login",
			Scope: model.WAFScopeGlobal, Priority: 10,
			MatchType: "path", MatchValue: "/go", MatchOp: "exact",
			Action: model.WAFActionRedirect, RedirectURL: "https://example.com/login",
			Enabled: true,
		},
	}
	if err := ExportRules(rules, nil, nil, map[uint]bool{}, dir, true); err != nil {
		t.Fatalf("ExportRules: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(HostWAFDir(dir), "rules.json"))
	if err != nil {
		t.Fatalf("read rules.json: %v", err)
	}
	var got exportedRules
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	compiled, ok := got.Global.Compiled.Path["/go"]
	if !ok {
		t.Fatalf("exact path 规则应进入 compiled 表: %s", string(raw))
	}
	if compiled.RedirectURL != "https://example.com/login" {
		t.Fatalf("compiled redirect_url = %q", compiled.RedirectURL)
	}
}

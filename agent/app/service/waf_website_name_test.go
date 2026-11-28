package service

import (
	"os"
	"strings"
	"testing"

	"github.com/3panel-dev/3panel/agent/app/model"
	"github.com/3panel-dev/3panel/agent/global"
	"gorm.io/gorm/clause"
)

// setupIngestWebsiteNameTest 复用 IngestLogs 测试基建，补建 websites 表并种入站点。
// PrimaryDomain 是站点名，Alias 故意取不同值，用来验证填充的是主域名而非别名。
func setupIngestWebsiteNameTest(t *testing.T) {
	t.Helper()
	setupIngestTestGlobals(t)
	if err := global.DB.AutoMigrate(&model.Website{}); err != nil {
		t.Fatalf("migrate websites: %v", err)
	}
	sites := []model.Website{
		{BaseModel: model.BaseModel{ID: 1}, PrimaryDomain: "a.example.com", Alias: "站点甲"},
		{BaseModel: model.BaseModel{ID: 2}, PrimaryDomain: "b.example.com", Alias: "站点乙"},
	}
	// Website 带 Domains / WebsiteSSL 关联，单测未迁移关联表，插入时一律跳过。
	if err := global.DB.Omit(clause.Associations).Create(&sites).Error; err != nil {
		t.Fatalf("seed websites: %v", err)
	}
}

// TestIngestLogsFillsWebsiteNameByWebsiteID 验证按 websiteId 回查填充 WebsiteName：
// 自带的非空值优先保留、查不到的 id 保持空值、无 websiteId 不参与回查，
// 且所有行都照常入库（回查绝不能丢事件）。
func TestIngestLogsFillsWebsiteNameByWebsiteID(t *testing.T) {
	setupIngestWebsiteNameTest(t)
	lines := []string{
		`{"websiteId":1,"ip":"1.1.1.1","action":"deny","attackType":"sqli"}`,
		`{"websiteId":2,"websiteName":"","ip":"2.2.2.2","action":"deny"}`,
		`{"websiteId":1,"websiteName":"self.example.com","ip":"3.3.3.3","action":"deny"}`,
		`{"websiteId":999,"ip":"4.4.4.4","action":"deny"}`,
		`{"ip":"5.5.5.5","action":"deny"}`,
	}
	logPath := prepareIngestBuffer(t, strings.Join(lines, "\n")+"\n")

	WAFService{}.IngestLogs()

	var got []model.WAFLog
	if err := global.DB.Order("id asc").Find(&got).Error; err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example.com", "b.example.com", "self.example.com", "", ""}
	if len(got) != len(want) {
		t.Fatalf("ingested %d logs, want %d (website name lookup must not drop entries)", len(got), len(want))
	}
	for i, w := range want {
		if got[i].WebsiteName != w {
			t.Errorf("log[%d] websiteName = %q, want %q", i, got[i].WebsiteName, w)
		}
	}
	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf(".collecting 必须被删除: %v", err)
	}
}

// TestIngestLogsWebsiteNameLookupFailureDoesNotBlockIngest 验证回查本身失败
// （websites 表不存在）时优雅降级：WebsiteName 保持空值，日志仍全部入库。
func TestIngestLogsWebsiteNameLookupFailureDoesNotBlockIngest(t *testing.T) {
	setupIngestTestGlobals(t) // 不建 websites 表，回查必然失败
	line := `{"websiteId":7,"ip":"1.1.1.1","action":"deny","attackType":"sqli"}` + "\n"
	logPath := prepareIngestBuffer(t, line)

	WAFService{}.IngestLogs()

	var got []model.WAFLog
	if err := global.DB.Find(&got).Error; err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("lookup failure must not block ingest: got %d logs, want 1", len(got))
	}
	if got[0].WebsiteName != "" {
		t.Fatalf("websiteName should stay empty on lookup failure, got %q", got[0].WebsiteName)
	}
	if _, err := os.Stat(logPath + ".collecting"); !os.IsNotExist(err) {
		t.Fatalf(".collecting 必须被删除: %v", err)
	}
}

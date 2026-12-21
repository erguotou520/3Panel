package middleware

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/3panel-dev/3panel/core/utils/re"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

func TestMain(m *testing.M) {
	re.Init()
	os.Exit(m.Run())
}

func newTestResolveDB(t *testing.T) *gorm.DB {
	t.Helper()
	dbFile := filepath.Join(t.TempDir(), "op_test.db")
	db, err := gorm.Open(sqlite.Open(dbFile), &gorm.Config{})
	if err != nil {
		t.Fatalf("open test db failed: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql db failed: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)").Error; err != nil {
		t.Fatalf("create table failed: %v", err)
	}
	if err := db.Exec("INSERT INTO users (id, name) VALUES (1, 'alice')").Error; err != nil {
		t.Fatalf("insert row failed: %v", err)
	}
	return db
}

func TestResolveByDBResolvesSafeIdentifier(t *testing.T) {
	dbItem := newTestResolveDB(t)
	values := map[string]interface{}{"uid": 1}
	resolveByDB(dbItem, values, []functionInfo{
		{InputColumn: "id", InputValue: "uid", DB: "users", OutputColumn: "name", OutputValue: "uname"},
	})
	if got, ok := values["uname"]; !ok || got != "alice" {
		t.Fatalf("expected uname=alice, got %v (ok=%v)", got, ok)
	}
}

func TestResolveByDBSkipsUnsafeIdentifier(t *testing.T) {
	dbItem := newTestResolveDB(t)
	values := map[string]interface{}{"uid": 1}
	resolveByDB(dbItem, values, []functionInfo{
		{InputColumn: "id", InputValue: "uid", DB: "users; DROP TABLE users", OutputColumn: "name", OutputValue: "uname"},
	})
	if _, ok := values["uname"]; ok {
		t.Fatal("unsafe identifier must be skipped, but value was resolved")
	}
	var count int64
	if err := dbItem.Raw("SELECT COUNT(*) FROM users").Scan(&count).Error; err != nil {
		t.Fatalf("query users failed after unsafe identifier: %v", err)
	}
	if count != 1 {
		t.Fatalf("users table was altered, count=%d", count)
	}
}

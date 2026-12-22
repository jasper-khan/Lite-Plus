package accounts

import (
	"testing"

	"github.com/nuomiiiii/lite/database/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func resetPasswordTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	if err := db.AutoMigrate(&models.User{}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []models.User{{UUID: "owner-a", Username: "alice", Passwd: "old-hash"}, {UUID: "owner-b", Username: "bob", Passwd: "other-hash"}} {
		if err := db.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestForceResetPasswordUpdatesOnlyTargetUser(t *testing.T) {
	db := resetPasswordTestDB(t)
	owner, err := forceResetPasswordWithDB(db, "alice", "new-hash")
	if err != nil || owner != "owner-a" {
		t.Fatalf("owner=%q err=%v", owner, err)
	}
	var alice, bob models.User
	if err := db.First(&alice, "uuid = ?", "owner-a").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.First(&bob, "uuid = ?", "owner-b").Error; err != nil {
		t.Fatal(err)
	}
	if alice.Passwd != "new-hash" {
		t.Fatal("password did not change")
	}
	if bob.Passwd != "other-hash" {
		t.Fatal("other user's password changed")
	}
}

func TestForceResetPasswordMissingUserErrors(t *testing.T) {
	db := resetPasswordTestDB(t)
	if _, err := forceResetPasswordWithDB(db, "missing", "new-hash"); err == nil {
		t.Fatal("expected missing user error")
	}
}

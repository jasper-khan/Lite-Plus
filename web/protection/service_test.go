package protection

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/cmd/flags"
	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	protstore "github.com/nuomiiiii/lite/database/protection"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils/instancekey"
	agent_runtime "github.com/nuomiiiii/lite/web/agent"
)

func TestMain(m *testing.M) {
	cleanup := instancekey.SetupTempFileForTest()
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DatabaseFile = "file:web_protection_service_test?mode=memory&cache=shared"
	db := dbcore.GetDBInstance()
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func TestSaveWhitelistDoesNotRevokePeerGroupBan(t *testing.T) {
	nodeA := "node-a-" + uuid.NewString()[:8]
	nodeB := "node-b-" + uuid.NewString()[:8]
	groupID := "grp-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		agent_runtime.RemoveV2EventQueue(nodeA)
		agent_runtime.RemoveV2EventQueue(nodeB)
		_ = protstore.DeleteClient(nodeA)
		_ = protstore.DeleteClient(nodeB)
		_ = protstore.DeleteGroup(groupID)
	})
	if err := protstore.SaveGroup(&models.ProtectionGroup{ID: groupID, Name: "g", Enabled: true, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := protstore.ReplaceMembers(groupID, []string{nodeA, nodeB}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	banID := "gb-" + uuid.NewString()[:8]
	if err := dbcore.GetDBInstance().Create(&models.ProtectionBan{
		BanID: banID, EventID: banID, IP: "192.0.2.7", SourceNode: nodeB, GroupID: groupID,
		ReasonType: v2.ProtectionReasonShared, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Status: v2.ProtectionBanActive,
	}).Error; err != nil {
		t.Fatal(err)
	}

	if _, err := SaveConfig(nodeA, v2.ProtectionConfig{Enabled: true, Whitelist: []string{"192.0.2.0/24"}}); err != nil {
		t.Fatalf("SaveConfig A failed: %v", err)
	}
	var got models.ProtectionBan
	if err := dbcore.GetDBInstance().Where("ban_id = ?", banID).Take(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got.Status != v2.ProtectionBanActive {
		t.Fatalf("B's group ban status = %q, want %q", got.Status, v2.ProtectionBanActive)
	}
	if eventsB := agent_runtime.TakeV2Events(nodeB, nil, 10); len(eventsB) != 0 {
		t.Fatalf("expected 0 events for B, got %+v", eventsB)
	}
	eventsA := agent_runtime.TakeV2Events(nodeA, nil, 10)
	if len(eventsA) != 1 || eventsA[0].Method != v2.MethodAgentProtectionApplyConfig {
		t.Fatalf("expected 1 applyConfig event for A, got %+v", eventsA)
	}
}

func TestSaveCIDRWhitelistWith128LocalBansQueuesApplyConfig(t *testing.T) {
	node := "node-128-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		agent_runtime.RemoveV2EventQueue(node)
		_ = protstore.DeleteClient(node)
	})
	db := dbcore.GetDBInstance()
	now := time.Now().UTC()
	for i := 1; i <= 128; i++ {
		id := fmt.Sprintf("lb-%s-%d", node, i)
		if err := db.Create(&models.ProtectionBan{
			BanID: id, EventID: id, IP: fmt.Sprintf("192.0.2.%d", i), SourceNode: node,
			ReasonType: v2.ProtectionReasonSSHAuth, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Status: v2.ProtectionBanActive,
		}).Error; err != nil {
			t.Fatal(err)
		}
	}

	if _, err := SaveConfig(node, v2.ProtectionConfig{Enabled: true, Whitelist: []string{"192.0.2.0/24"}}); err != nil {
		t.Fatalf("SaveConfig must not fail with 128 matching local bans: %v", err)
	}
	row, err := protstore.GetConfig(node)
	if err != nil || row == nil {
		t.Fatalf("GetConfig: row=%v err=%v", row, err)
	}
	if row.DeliveryStatus != protstore.DeliveryQueued {
		t.Fatalf("delivery status = %q, want %q", row.DeliveryStatus, protstore.DeliveryQueued)
	}
	var activeCount int64
	db.Model(&models.ProtectionBan{}).Where("source_node = ? AND status = ?", node, v2.ProtectionBanActive).Count(&activeCount)
	if activeCount != 0 {
		t.Fatalf("expected 0 active local bans after CIDR whitelist save, got %d", activeCount)
	}
	events := agent_runtime.TakeV2Events(node, nil, 150)
	if len(events) != 1 || events[0].Method != v2.MethodAgentProtectionApplyConfig {
		t.Fatalf("expected exactly 1 applyConfig event without unban flood, got %d events", len(events))
	}
}

func TestHitEligibleForFanoutHonorsCIDRWhitelist(t *testing.T) {
	node := "node-fanout-" + uuid.NewString()[:8]
	groupID := "grp-fanout-" + uuid.NewString()[:8]
	db := dbcore.GetDBInstance()
	if err := db.Create(&models.Client{
		UUID:                     node,
		Token:                    "tok-" + node,
		Name:                     node,
		RemoteProtocol:           2,
		ServiceProtection:        true,
		ServiceProtectionVersion: v2.ServiceProtectionVersion,
	}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Where("uuid = ?", node).Delete(&models.Client{})
		_ = protstore.DeleteGroup(groupID)
	})
	pol := v2.ProtectionPolicy{
		ID:      "p1",
		Enabled: true,
		Mode:    v2.ProtectionModeEnforce,
		GroupID: groupID,
	}
	cfg := v2.ProtectionConfig{
		Revision:  3,
		Enabled:   true,
		Whitelist: []string{"10.0.0.0/24", "2001:db8:1::/48"},
		Policies:  []v2.ProtectionPolicy{pol},
	}
	created := time.Now().UTC().Format(time.RFC3339Nano)
	report := v2.ProtectionReportParams{ConfigRev: 0}
	for _, blocked := range []string{"10.0.0.5", "2001:db8:1:2::/64"} {
		hit := v2.ProtectionBanReason{IP: blocked, GroupID: groupID, PolicyID: pol.ID, CreatedAt: created}
		if hitEligibleForFanout(node, hit, cfg, &pol, blocked, report) {
			t.Fatalf("expected %q suppressed by CIDR whitelist even with ConfigRev=0", blocked)
		}
	}
	allowed := "198.51.100.9"
	hit := v2.ProtectionBanReason{IP: allowed, GroupID: groupID, PolicyID: pol.ID, CreatedAt: created}
	if !hitEligibleForFanout(node, hit, cfg, &pol, allowed, report) {
		t.Fatalf("expected non-whitelisted %q eligible for fanout", allowed)
	}
}

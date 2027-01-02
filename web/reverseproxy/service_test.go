package reverseproxy

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/cmd/flags"
	dbmodels "github.com/nuomiiiii/lite/database/models"
	"github.com/nuomiiiii/lite/database/dbcore"
	protstore "github.com/nuomiiiii/lite/database/protection"
	rpstore "github.com/nuomiiiii/lite/database/reverseproxy"
	nmmodels "github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/secretcrypt"
	nmstore "github.com/nuomiiiii/lite/nodemgt/store"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils/instancekey"
	agent_runtime "github.com/nuomiiiii/lite/web/agent"
	"github.com/nuomiiiii/lite/web/protection"
)

func TestMain(m *testing.M) {
	cleanup := instancekey.SetupTempFileForTest()
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DatabaseFile = "file:web_reverse_proxy_service_test?mode=memory&cache=shared"
	db := dbcore.GetDBInstance()
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	if err := db.AutoMigrate(nmmodels.All()...); err != nil {
		cleanup()
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

func newNode(t *testing.T) string {
	t.Helper()
	id := "rp-node-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		agent_runtime.RemoveV2EventQueue(id)
		_ = rpstore.DeleteClient(id)
		_ = protstore.DeleteClient(id)
		db := dbcore.GetDBInstance()
		db.Where("node_uuid = ?", id).Delete(&nmmodels.ControlCommand{})
		db.Where("node_uuid = ?", id).Delete(&nmmodels.Certificate{})
	})
	return id
}

func TestSaveConfigReuseRootCertAndIdempotent(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	sealedKey, err := secretcrypt.Seal("FAKE-KEY-PEM")
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(60 * 24 * time.Hour)
	root := &nmmodels.RootCertificate{
		ID:          "root-" + uuid.NewString()[:8],
		Domain:      "example.com",
		KeyPEM:      sealedKey,
		ChainPEM:    "FAKE-CHAIN-PEM",
		Fingerprint: "fp-root-1",
		Status:      nmmodels.CertIssued,
		NotAfter:    &future,
		AutoRenew:   true,
	}
	if err := st.UpsertRootCert(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dbcore.GetDBInstance().Where("id = ?", root.ID).Delete(&nmmodels.RootCertificate{})
	})

	// Uncovered domain must fail.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "bad.other.org", Upstream: "127.0.0.1:8080",
			CertMode: v2.ReverseProxyCertReuse, CertID: root.ID,
		}},
	}); err == nil {
		t.Fatal("uncovered domain must fail")
	}

	// Covered domain deploys root cert to node and records applyCert command.
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8080",
			CertMode: v2.ReverseProxyCertReuse, CertID: root.ID,
		}},
	})
	if err != nil {
		t.Fatalf("SaveConfig reuse root failed: %v", err)
	}
	saved := rpstore.ConfigFromRow(row)
	if saved.Sites[0].CertKey != "example.com" {
		t.Fatalf("cert_key = %q, want example.com", saved.Sites[0].CertKey)
	}
	certs, err := st.ListCerts(node)
	if err != nil || len(certs) != 1 || certs[0].RootCertID != root.ID {
		t.Fatalf("node certs = %+v, err=%v", certs, err)
	}
	if saved.Sites[0].CertID != certs[0].ID {
		t.Fatalf("site cert_id = %q, want child id %q", saved.Sites[0].CertID, certs[0].ID)
	}
	var cmdCount int64
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ? AND kind = ?", node, "applyCert").Count(&cmdCount)
	if cmdCount != 1 {
		t.Fatalf("applyCert count = %d, want 1", cmdCount)
	}

	// Saving again with the root ID must be idempotent and not duplicate child cert or applyCert.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "app.example.com", Upstream: "127.0.0.1:8080",
			CertMode: v2.ReverseProxyCertReuse, CertID: root.ID,
		}},
	}); err != nil {
		t.Fatalf("second SaveConfig failed: %v", err)
	}
	certs, _ = st.ListCerts(node)
	if len(certs) != 1 {
		t.Fatalf("expected 1 child cert after idempotent save, got %d", len(certs))
	}
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ? AND kind = ?", node, "applyCert").Count(&cmdCount)
	if cmdCount != 1 {
		t.Fatalf("expected still 1 applyCert command, got %d", cmdCount)
	}
}

func TestSaveConfigReuseNodeCert(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	existing := &nmmodels.Certificate{
		ID:            "nc-" + uuid.NewString()[:8],
		NodeUUID:      node,
		Domain:        "web.example.com",
		Source:        nmmodels.CertSourceACME,
		CoverWildcard: false,
		Status:        nmmodels.CertIssued,
	}
	if err := st.UpsertCert(existing); err != nil {
		t.Fatal(err)
	}
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "web.example.com", Upstream: "127.0.0.1:3000",
			CertMode: v2.ReverseProxyCertReuse, CertID: existing.ID,
		}},
	})
	if err != nil {
		t.Fatalf("SaveConfig reuse node cert failed: %v", err)
	}
	saved := rpstore.ConfigFromRow(row)
	if saved.Sites[0].CertKey != "web.example.com" || saved.Sites[0].CertID != existing.ID {
		t.Fatalf("unexpected saved site: %+v", saved.Sites[0])
	}
	var cmdCount int64
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ?", node).Count(&cmdCount)
	if cmdCount != 0 {
		t.Fatalf("reusing node cert should not enqueue commands, got %d", cmdCount)
	}
}

func TestSaveConfigIssueACME(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	_ = st.DeleteSetting("cf_api_token")
	_ = st.DeleteSetting("acme_email")
	t.Cleanup(func() {
		_ = st.DeleteSetting("cf_api_token")
		_ = st.DeleteSetting("acme_email")
	})

	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "api.example.com", Upstream: "127.0.0.1:9000",
			CertMode: v2.ReverseProxyCertIssue,
		}},
	}); err == nil || !strings.Contains(err.Error(), "Cloudflare") {
		t.Fatalf("expected missing CF token error, got %v", err)
	}

	if err := st.SetSetting("cf_api_token", "dummy-cf-token"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("acme_email", "ops@example.com"); err != nil {
		t.Fatal(err)
	}
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "api.example.com", Upstream: "127.0.0.1:9000",
			CertMode: v2.ReverseProxyCertIssue,
		}},
	})
	if err != nil {
		t.Fatalf("SaveConfig issue failed: %v", err)
	}
	saved := rpstore.ConfigFromRow(row)
	if saved.Sites[0].CertKey != "api.example.com" || saved.Sites[0].CertID == "" {
		t.Fatalf("unexpected site cert fields: %+v", saved.Sites[0])
	}
	certs, _ := st.ListCerts(node)
	if len(certs) != 1 || !certs[0].AutoRenew || certs[0].Status != nmmodels.CertPending {
		t.Fatalf("expected 1 pending auto-renew cert, got %+v", certs)
	}
	var csrCount int64
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ? AND kind = ?", node, "needCSR").Count(&csrCount)
	if csrCount != 1 {
		t.Fatalf("needCSR count = %d, want 1", csrCount)
	}

	// Second save while pending must not enqueue another needCSR.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "api.example.com", Upstream: "127.0.0.1:9000",
			CertMode: v2.ReverseProxyCertIssue,
		}},
	}); err != nil {
		t.Fatalf("second SaveConfig issue failed: %v", err)
	}
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ? AND kind = ?", node, "needCSR").Count(&csrCount)
	if csrCount != 1 {
		t.Fatalf("expected still 1 needCSR command, got %d", csrCount)
	}
}

func TestProtectionLinkagePreservesUserPoliciesAndThresholds(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID:       "nc-prot-" + uuid.NewString()[:8],
		NodeUUID: node,
		Domain:   "blog.example.com",
		Source:   nmmodels.CertSourceACME,
		Status:   nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	// Seed manual user source & policy.
	if _, err := protstore.SaveConfig(node, v2.ProtectionConfig{
		Enabled: true,
		Sources: []v2.ProtectionLogSource{{ID: "user-src-1", Format: v2.ProtectionLogSSHD, Path: v2.ProtectionJournalSSHD, BindProtocol: "tcp", BindPort: "22"}},
		Policies: []v2.ProtectionPolicy{{ID: "user-pol-1", Name: "SSH", Enabled: true, Mode: v2.ProtectionModeEnforce, Protocol: "tcp", Port: "22", SourceID: "user-src-1"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Enable protect on a direct site.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "blog.example.com", Upstream: "127.0.0.1:4000",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig protect failed: %v", err)
	}
	protRow, _ := protstore.GetConfig(node)
	protCfg := protstore.ConfigFromRow(protRow)
	if len(protCfg.Sources) != 2 || len(protCfg.Policies) != 2 {
		t.Fatalf("expected 2 sources & 2 policies, got %+v", protCfg)
	}
	var rpIdx = -1
	for i := range protCfg.Policies {
		if protCfg.Policies[i].ID == "rp-pol-site1" {
			rpIdx = i
		}
	}
	if rpIdx < 0 || protCfg.Policies[rpIdx].Mode != v2.ProtectionModeEnforce || protCfg.Policies[rpIdx].RequestThreshold != 120 {
		t.Fatalf("unexpected managed policy: %+v", protCfg.Policies)
	}

	// User tunes managed policy threshold and ban duration in Service Protection.
	protCfg.Policies[rpIdx].RequestThreshold = 300
	protCfg.Policies[rpIdx].BanDurationSec = 1800
	if _, err := protstore.SaveConfig(node, protCfg); err != nil {
		t.Fatal(err)
	}

	// Switch site to proxy mode: tuned thresholds kept, Mode forced to observe.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "blog.example.com", Upstream: "127.0.0.1:4000",
			ListenPort: 8443, DeployMode: v2.ReverseProxyDeployProxy,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig proxy failed: %v", err)
	}
	protRow, _ = protstore.GetConfig(node)
	protCfg = protstore.ConfigFromRow(protRow)
	var gotPol *v2.ProtectionPolicy
	var gotSrc *v2.ProtectionLogSource
	for i := range protCfg.Policies {
		if protCfg.Policies[i].ID == "rp-pol-site1" {
			gotPol = &protCfg.Policies[i]
		}
	}
	for i := range protCfg.Sources {
		if protCfg.Sources[i].ID == "rp-src-site1" {
			gotSrc = &protCfg.Sources[i]
		}
	}
	if gotPol == nil || gotPol.RequestThreshold != 300 || gotPol.BanDurationSec != 1800 || gotPol.Mode != v2.ProtectionModeObserve || gotPol.Port != "8443" {
		t.Fatalf("managed policy mismatch after update: %+v", gotPol)
	}
	if gotSrc == nil || gotSrc.Format != v2.ProtectionLogCaddyJSON || gotSrc.Path != v2.ReverseProxyCaddyAccessLog || gotSrc.BindPort != "8443" {
		t.Fatalf("managed source mismatch after update: %+v", gotSrc)
	}

	// Disable protect: only rp-* removed, user-* untouched.
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "blog.example.com", Upstream: "127.0.0.1:4000",
			ListenPort: 8443, DeployMode: v2.ReverseProxyDeployProxy,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: false,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig unprotect failed: %v", err)
	}
	protRow, _ = protstore.GetConfig(node)
	protCfg = protstore.ConfigFromRow(protRow)
	if len(protCfg.Sources) != 1 || protCfg.Sources[0].ID != "user-src-1" || len(protCfg.Policies) != 1 || protCfg.Policies[0].ID != "user-pol-1" {
		t.Fatalf("expected only user-* to remain, got %+v", protCfg)
	}
}

func TestSaveConfigRejectedLeavesNothingPersisted(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-rej-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "blog.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	base := v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "blog.example.com", Upstream: "127.0.0.1:4000",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}
	if _, err := SaveConfig(node, base); err != nil {
		t.Fatalf("initial save failed: %v", err)
	}
	before, _ := rpstore.GetConfig(node)

	// A manual policy now references the managed log source.
	protRow, _ := protstore.GetConfig(node)
	protCfg := protstore.ConfigFromRow(protRow)
	protCfg.Policies = append(protCfg.Policies, v2.ProtectionPolicy{
		ID: "user-watch-1", Name: "watch rp", Enabled: true, Mode: v2.ProtectionModeObserve,
		Protocol: "tcp", Port: "443", SourceID: "rp-src-site1",
	})
	if _, err := protstore.SaveConfig(node, protCfg); err != nil {
		t.Fatal(err)
	}

	// Deleting the site must be rejected: the manual policy would dangle.
	del := base
	del.Sites = nil
	if _, err := SaveConfig(node, del); err == nil {
		t.Fatal("delete with a manual policy referencing the managed source must be rejected")
	}
	after, _ := rpstore.GetConfig(node)
	if after == nil || after.Revision != before.Revision || after.DeliveryStatus != before.DeliveryStatus ||
		after.AppliedRevision != before.AppliedRevision || len(rpstore.ConfigFromRow(after).Sites) != 1 {
		t.Fatalf("rejected save must not change the persisted row: before=%+v after=%+v", before, after)
	}
}

func TestCertKeyCollisionRejected(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	single := &nmmodels.Certificate{
		ID: "nc-single-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(single); err != nil {
		t.Fatal(err)
	}
	sealedKey, err := secretcrypt.Seal("FAKE-KEY-PEM")
	if err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(60 * 24 * time.Hour)
	root := &nmmodels.RootCertificate{
		ID: "root-col-" + uuid.NewString()[:8], Domain: "example.com",
		KeyPEM: sealedKey, ChainPEM: "FAKE-CHAIN-PEM", Fingerprint: "fp-col",
		Status: nmmodels.CertIssued, NotAfter: &future, AutoRenew: true,
	}
	if err := st.UpsertRootCert(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dbcore.GetDBInstance().Where("id = ?", root.ID).Delete(&nmmodels.RootCertificate{})
	})

	_, err = SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{
			{ID: "a", Enabled: true, Domain: "example.com", Upstream: "127.0.0.1:8001", CertMode: v2.ReverseProxyCertReuse, CertID: single.ID},
			{ID: "b", Enabled: true, Domain: "web.example.com", Upstream: "127.0.0.1:8002", CertMode: v2.ReverseProxyCertReuse, CertID: root.ID},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "共用证书文件") {
		t.Fatalf("expected cert key collision error, got %v", err)
	}
	if row, _ := rpstore.GetConfig(node); row != nil && row.Revision > 0 {
		t.Fatalf("colliding save must not persist: %+v", row)
	}
}

func TestACMEReuseForcesAutoRenew(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	_ = st.DeleteSetting("cf_api_token")
	_ = st.DeleteSetting("acme_email")
	if err := st.SetSetting("cf_api_token", "dummy-cf-token"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("acme_email", "ops@example.com"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = st.DeleteSetting("cf_api_token")
		_ = st.DeleteSetting("acme_email")
	})
	future := time.Now().UTC().Add(60 * 24 * time.Hour)
	existing := &nmmodels.Certificate{
		ID: "nc-ar-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "api.example.com", Source: nmmodels.CertSourceACME,
		Status: nmmodels.CertIssued, NotAfter: &future, AutoRenew: false,
	}
	if err := st.UpsertCert(existing); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "api.example.com", Upstream: "127.0.0.1:9000",
			CertMode: v2.ReverseProxyCertIssue,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig issue-reuse failed: %v", err)
	}
	certs, _ := st.ListCerts(node)
	if len(certs) != 1 || !certs[0].AutoRenew {
		t.Fatalf("reused ACME cert must be forced to auto-renew: %+v", certs)
	}
	var csrCount int64
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ? AND kind = ?", node, "needCSR").Count(&csrCount)
	if csrCount != 0 {
		t.Fatalf("valid existing cert must not be re-issued, needCSR=%d", csrCount)
	}
}

func TestMergeUserProtectionConfigKeepsManagedItems(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-merge-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "merge.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine: v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "merge.example.com", Upstream: "127.0.0.1:4100",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	// A stale protection page holds only the user entry (rp items missing).
	stale := v2.ProtectionConfig{
		Enabled: true,
		Sources: []v2.ProtectionLogSource{{ID: "user-src-1", Format: v2.ProtectionLogSSHD, Path: v2.ProtectionJournalSSHD, BindProtocol: "tcp", BindPort: "22"}},
		Policies: []v2.ProtectionPolicy{{ID: "user-pol-1", Name: "SSH", Enabled: true, Mode: v2.ProtectionModeEnforce, Protocol: "tcp", Port: "22", SourceID: "user-src-1"}},
	}
	merged, err := MergeUserProtectionConfig(node, stale)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Sources) != 2 || len(merged.Policies) != 2 {
		t.Fatalf("merge must re-attach managed items: %+v", merged)
	}
	// Incoming (possibly stale) managed copies must be dropped, not saved.
	tampered := stale
	tampered.Policies = append(tampered.Policies, v2.ProtectionPolicy{
		ID: "rp-pol-site1", Name: "tampered", Enabled: true, Mode: v2.ProtectionModeEnforce,
		Protocol: "tcp", Port: "22", SourceID: "rp-src-site1",
	})
	tampered.Sources = append(tampered.Sources, v2.ProtectionLogSource{
		ID: "rp-src-site1", Format: v2.ProtectionLogCaddyJSON, Path: "/tmp/stale.json", BindProtocol: "tcp", BindPort: "22",
	})
	merged, err = MergeUserProtectionConfig(node, tampered)
	if err != nil {
		t.Fatal(err)
	}
	var src *v2.ProtectionLogSource
	var pol *v2.ProtectionPolicy
	for i := range merged.Sources {
		if merged.Sources[i].ID == "rp-src-site1" {
			src = &merged.Sources[i]
		}
	}
	for i := range merged.Policies {
		if merged.Policies[i].ID == "rp-pol-site1" {
			pol = &merged.Policies[i]
		}
	}
	if src == nil || src.Path != v2.ReverseProxyNginxAccessLog || src.BindPort != "443" {
		t.Fatalf("stale managed source must be replaced by the live one: %+v", src)
	}
	if pol == nil || pol.Port != "443" || pol.Name == "tampered" {
		t.Fatalf("stale managed policy must be replaced by the live one: %+v", pol)
	}
}

func TestCompleteResultGuardsAndCertReloadFailure(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-cr-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "cr.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	cfg := v2.ReverseProxyConfig{
		Enabled: true,
		Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "cr.example.com", Upstream: "127.0.0.1:4200",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	}
	row, err := SaveConfig(node, cfg)
	if err != nil {
		t.Fatalf("save rev1 failed: %v", err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
	})
	got, _ := rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryApplied || got.AppliedRevision != row.Revision {
		t.Fatalf("apply receipt not recorded: %+v", got)
	}

	// rev2 saved; a late rev1 receipt must not regress delivery state.
	cfg2 := cfg
	cfg2.Sites = []v2.ReverseProxySite{{
		ID: "s1", Enabled: true, Domain: "cr.example.com", Upstream: "127.0.0.1:4201",
		CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
	}}
	row2, err := SaveConfig(node, cfg2)
	if err != nil {
		t.Fatalf("save rev2 failed: %v", err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
	})
	got, _ = rpstore.GetConfig(node)
	if got.DeliveryStatus == rpstore.DeliveryApplied && got.AppliedRevision == row.Revision {
		t.Fatalf("stale receipt regressed delivery state: %+v", got)
	}

	// rev2 applied, then a failed cert reload marks delivery failed and
	// keeps the last applied revision, so the periodic push retries.
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row2.Revision,
	})
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindCertReload, Status: v2.ReverseProxyStatusError,
		Error: "reload failed", Revision: row2.Revision,
	})
	got, _ = rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryFailed || got.DeliveryError != "reload failed" {
		t.Fatalf("cert reload failure not surfaced: %+v", got)
	}
	if got.AppliedRevision != row2.Revision {
		t.Fatalf("applied revision must survive a reload failure: %+v", got)
	}
	due, _ := rpstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("failed cert reload must enter the retry queue")
	}
}

func TestProtectionLinkageJoinsReferencedGroup(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	groupID := "grp-" + uuid.NewString()[:8]
	if err := protstore.SaveGroup(&dbmodels.ProtectionGroup{ID: groupID, Name: "rp-group", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = protstore.DeleteGroup(groupID)
	})
	certRow := &nmmodels.Certificate{
		ID: "nc-grp-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "grp.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine: v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "grp.example.com", Upstream: "127.0.0.1:4300",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
			ProtectionGroupID: groupID,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig group failed: %v", err)
	}
	if !protstore.IsMember(groupID, node) {
		t.Fatal("protected site with a group must join the group membership")
	}
}

func TestSaveConfigAtomicRollbackOnProtectionFailure(t *testing.T) {
	node := newNode(t)
	db := dbcore.GetDBInstance()
	st := nmstore.New(db)
	groupID := "grp-rb-" + uuid.NewString()[:8]
	if err := protstore.SaveGroup(&dbmodels.ProtectionGroup{ID: groupID, Name: "rb-group", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db.Exec("DROP TRIGGER IF EXISTS trg_fail_prot_insert")
		_ = protstore.DeleteGroup(groupID)
	})
	_ = st.SetSetting("cf_api_token", "dummy-cf-token")
	_ = st.SetSetting("acme_email", "ops@example.com")
	t.Cleanup(func() {
		_ = st.DeleteSetting("cf_api_token")
		_ = st.DeleteSetting("acme_email")
	})
	if err := db.Exec(`CREATE TRIGGER trg_fail_prot_insert BEFORE INSERT ON client_protection_configs BEGIN SELECT RAISE(ABORT, 'injected protection failure'); END`).Error; err != nil {
		t.Fatal(err)
	}
	_, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "rollback.example.com", Upstream: "127.0.0.1:4400",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertIssue, Protect: true, ProtectionGroupID: groupID,
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "injected protection failure") {
		t.Fatalf("expected trigger error, got %v", err)
	}
	if row, _ := rpstore.GetConfig(node); row != nil {
		t.Fatalf("reverse proxy row must roll back: %+v", row)
	}
	if certs, _ := st.ListCerts(node); len(certs) != 0 {
		t.Fatalf("certs must roll back: %+v", certs)
	}
	var cmdCount int64
	db.Model(&nmmodels.ControlCommand{}).Where("node_uuid = ?", node).Count(&cmdCount)
	if cmdCount != 0 {
		t.Fatalf("control commands must roll back, got %d", cmdCount)
	}
	if protstore.IsMember(groupID, node) {
		t.Fatal("group membership must roll back")
	}
}

func TestCertCollisionLeavesNoSideEffects(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	_ = st.SetSetting("cf_api_token", "dummy-cf-token")
	_ = st.SetSetting("acme_email", "ops@example.com")
	t.Cleanup(func() {
		_ = st.DeleteSetting("cf_api_token")
		_ = st.DeleteSetting("acme_email")
	})
	groupID := "grp-col-" + uuid.NewString()[:8]
	if err := protstore.SaveGroup(&dbmodels.ProtectionGroup{ID: groupID, Name: "col-group", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = protstore.DeleteGroup(groupID)
	})
	single := &nmmodels.Certificate{
		ID: "nc-c1-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	future := time.Now().UTC().Add(60 * 24 * time.Hour)
	other := &nmmodels.Certificate{
		ID: "nc-c2-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "other.example.com", Source: nmmodels.CertSourceACME,
		Status: nmmodels.CertIssued, NotAfter: &future, AutoRenew: false,
	}
	if err := st.UpsertCert(single); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCert(other); err != nil {
		t.Fatal(err)
	}
	other.AutoRenew = false
	if err := st.UpsertCert(other); err != nil {
		t.Fatal(err)
	}
	sealedKey, err := secretcrypt.Seal("FAKE-KEY-PEM")
	if err != nil {
		t.Fatal(err)
	}
	root := &nmmodels.RootCertificate{
		ID: "root-c2-" + uuid.NewString()[:8], Domain: "example.com",
		KeyPEM: sealedKey, ChainPEM: "FAKE-CHAIN-PEM", Fingerprint: "fp-c2",
		Status: nmmodels.CertIssued, NotAfter: &future, AutoRenew: true,
	}
	if err := st.UpsertRootCert(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dbcore.GetDBInstance().Where("id = ?", root.ID).Delete(&nmmodels.RootCertificate{})
	})
	_, err = SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{
			{ID: "a", Enabled: true, Domain: "example.com", Upstream: "127.0.0.1:8001", CertMode: v2.ReverseProxyCertReuse, CertID: single.ID},
			{ID: "b", Enabled: true, Domain: "web.example.com", Upstream: "127.0.0.1:8002", CertMode: v2.ReverseProxyCertReuse, CertID: root.ID},
			{ID: "c", Enabled: true, Domain: "other.example.com", Upstream: "127.0.0.1:8003", CertMode: v2.ReverseProxyCertIssue, Protect: true, ProtectionGroupID: groupID},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "共用证书文件") {
		t.Fatalf("expected cert collision error, got %v", err)
	}
	certs, _ := st.ListCerts(node)
	if len(certs) != 2 {
		t.Fatalf("collision must not create extra certs, got %d", len(certs))
	}
	gotOther, _ := st.GetCert(other.ID)
	if gotOther.AutoRenew {
		t.Fatal("collision must not flip AutoRenew on other cert")
	}
	var cmdCount int64
	dbcore.GetDBInstance().Model(&nmmodels.ControlCommand{}).Where("node_uuid = ?", node).Count(&cmdCount)
	if cmdCount != 0 {
		t.Fatalf("collision must not enqueue commands, got %d", cmdCount)
	}
	if protstore.IsMember(groupID, node) {
		t.Fatal("collision must not join group")
	}
}

func TestAddMemberPreservesPeerDeliveryState(t *testing.T) {
	node := newNode(t)
	peer := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	groupID := "grp-peer-" + uuid.NewString()[:8]
	if err := protstore.SaveGroup(&dbmodels.ProtectionGroup{ID: groupID, Name: "peer-group", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = protstore.DeleteGroup(groupID)
	})
	now := time.Now().UTC()
	if err := dbcore.GetDBInstance().Create(&dbmodels.ProtectionGroupMember{
		GroupID: groupID, Client: peer, AppliedRevision: 9, DeliveryStatus: protstore.DeliveryApplied, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	certRow := &nmmodels.Certificate{
		ID: "nc-peer-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "peer.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true,
		Engine:  v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "peer.example.com", Upstream: "127.0.0.1:4301",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
			ProtectionGroupID: groupID,
		}},
	}); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	members, _ := protstore.ListMembers(groupID)
	var peerRow *dbmodels.ProtectionGroupMember
	var nodeJoined bool
	for i := range members {
		if members[i].Client == peer {
			peerRow = &members[i]
		}
		if members[i].Client == node {
			nodeJoined = true
		}
	}
	if !nodeJoined || peerRow == nil || peerRow.AppliedRevision != 9 || peerRow.DeliveryStatus != protstore.DeliveryApplied {
		t.Fatalf("adding member must preserve peer delivery state: members=%+v", members)
	}
}

func TestCompleteResultSiteErrorRetryAndStaleCapabilityGuard(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-sr-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "sr.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	cfg := v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "sr.example.com", Upstream: "127.0.0.1:4500",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	}
	rev1, err := SaveConfig(node, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// status=ok with a site-level error must be recorded as failed and queued.
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: rev1.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "sr.example.com", Status: v2.ReverseProxySiteError, Error: "cert invalid"}},
	})
	got, _ := rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryFailed || got.DeliveryError != "cert invalid" || got.AppliedRevision != 0 {
		t.Fatalf("site error with status=ok must fail delivery: %+v", got)
	}
	due, _ := rpstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("site-level failure must stay in retry queue")
	}

	// needsApply retries timed-out sent even when AppliedRevision == Revision.
	oldTime := time.Now().UTC().Add(-5 * time.Minute)
	if needsApply(dbmodels.ClientReverseProxyConfig{
		Revision: 2, AppliedRevision: 2, DeliveryStatus: rpstore.DeliverySent, DeliveryUpdatedAt: &oldTime,
	}) != true {
		t.Fatal("timed-out sent row with equal applied revision must retry")
	}

	// Save rev2 with nginx and apply; a late rev1 caddy receipt must not overwrite capability.
	cfg2 := cfg
	cfg2.Engine = v2.ReverseProxyEngineNginx
	rev2, err := SaveConfig(node, cfg2)
	if err != nil {
		t.Fatal(err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: rev2.Revision,
		Capability: &v2.ReverseProxyCapability{Linux: true, ActiveEngine: v2.ReverseProxyEngineNginx},
	})
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: rev1.Revision,
		Capability: &v2.ReverseProxyCapability{Linux: true, ActiveEngine: v2.ReverseProxyEngineCaddy},
	})
	got, _ = rpstore.GetConfig(node)
	cap := rpstore.CapabilityFromRow(got)
	if cap == nil || cap.ActiveEngine != v2.ReverseProxyEngineNginx {
		t.Fatalf("late rev1 receipt must not overwrite active_engine: %+v", cap)
	}
}

func TestMergeUserProtectionConfigAllowsCurrentTuningAndRejectsStale(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-tune-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "tune.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "tune.example.com", Upstream: "127.0.0.1:4600",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployProxy,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	protRow, _ := protstore.GetConfig(node)
	cur := protstore.ConfigFromRow(protRow)
	// Current-revision tuning survives MergeUserProtectionConfig -> NormalizeConfig -> SaveConfig,
	// while structural edits (port/name) are ignored and proxy deploy_mode forces observe.
	tuned := cur
	for i := range tuned.Policies {
		if tuned.Policies[i].ID == "rp-pol-site1" {
			tuned.Policies[i].RequestThreshold = 300
			tuned.Policies[i].BanDurationSec = 1800
			tuned.Policies[i].Mode = v2.ProtectionModeEnforce
			tuned.Policies[i].Port = "22"
			tuned.Policies[i].Name = "tampered"
		}
	}
	merged, err := MergeUserProtectionConfig(node, tuned)
	if err != nil {
		t.Fatal(err)
	}
	norm, err := protection.NormalizeConfig(merged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protection.SaveConfig(node, norm); err != nil {
		t.Fatal(err)
	}
	protRow, _ = protstore.GetConfig(node)
	got := protstore.ConfigFromRow(protRow)
	var pol *v2.ProtectionPolicy
	for i := range got.Policies {
		if got.Policies[i].ID == "rp-pol-site1" {
			pol = &got.Policies[i]
		}
	}
	if pol == nil || pol.RequestThreshold != 300 || pol.BanDurationSec != 1800 || pol.Mode != v2.ProtectionModeObserve || pol.Port != "443" || pol.Name == "tampered" {
		t.Fatalf("unexpected merged policy after current tuning: %+v", pol)
	}

	// Stale revision cannot overwrite tuned values.
	stale := got
	stale.Revision = got.Revision - 1
	for i := range stale.Policies {
		if stale.Policies[i].ID == "rp-pol-site1" {
			stale.Policies[i].RequestThreshold = 999
		}
	}
	merged, err = MergeUserProtectionConfig(node, stale)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range merged.Policies {
		if p.ID == "rp-pol-site1" && p.RequestThreshold != 300 {
			t.Fatalf("stale revision must not change threshold: %+v", p)
		}
	}
}

func TestViewReflectsRealProtectionRuntimeAndPolicyMode(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-view-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "view.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "view.example.com", Upstream: "127.0.0.1:4700",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployProxy,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// Wanted=true but capability not ready yet -> View must report runtime_ready=false, runtime_enabled=false.
	if err := protstore.MarkRuntimeWanted(node, true); err != nil {
		t.Fatal(err)
	}
	v, err := View(dbmodels.Client{UUID: node, Name: "n"})
	if err != nil {
		t.Fatal(err)
	}
	pv := v["protection"].(map[string]any)
	if pv["runtime_ready"] != false || pv["runtime_enabled"] != false {
		t.Fatalf("view must reflect real capability instead of runtime_wanted: %+v", pv)
	}
	pols := pv["policies"].(map[string]any)
	s1 := pols["site1"].(map[string]any)
	if s1["enabled"] != true || s1["mode"] != v2.ProtectionModeObserve {
		t.Fatalf("view must include managed policy state: %+v", s1)
	}
	// Now capability reports ready and enabled -> View flips true.
	if err := protstore.SaveCapability(node, v2.ProtectionCapability{RuntimeReady: true, RuntimeEnabled: true}); err != nil {
		t.Fatal(err)
	}
	v, err = View(dbmodels.Client{UUID: node, Name: "n"})
	if err != nil {
		t.Fatal(err)
	}
	pv = v["protection"].(map[string]any)
	if pv["runtime_ready"] != true || pv["runtime_enabled"] != true {
		t.Fatalf("view must reflect ready capability: %+v", pv)
	}
}

func TestInterleavedProtectionAndReverseProxySaveKeepsManagedItems(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-il-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "il.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	// Seed user protection policy (rev 1).
	initialUser := v2.ProtectionConfig{
		Enabled:  true,
		Sources:  []v2.ProtectionLogSource{{ID: "user-src-1", Format: v2.ProtectionLogSSHD, Path: v2.ProtectionJournalSSHD, BindProtocol: "tcp", BindPort: "22"}},
		Policies: []v2.ProtectionPolicy{{ID: "user-pol-1", Name: "SSH", Enabled: true, Mode: v2.ProtectionModeEnforce, Protocol: "tcp", Port: "22", SourceID: "user-src-1", RequestThreshold: 10}},
	}
	if _, err := protstore.SaveConfig(node, initialUser); err != nil {
		t.Fatal(err)
	}
	protRow, _ := protstore.GetConfig(node)
	reqA := protstore.ConfigFromRow(protRow)
	reqA.Policies[0].RequestThreshold = 20
	// Request A pre-merges before Request B runs.
	if _, err := MergeUserProtectionConfig(node, reqA); err != nil {
		t.Fatal(err)
	}
	// Request B adds a protected reverse-proxy site (prot rev 2).
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineNginx,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "il.example.com", Upstream: "127.0.0.1:4800",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// Request A saves its original payload through SaveUserProtectionConfig (prot rev 3).
	saved, err := SaveUserProtectionConfig(node, reqA)
	if err != nil {
		t.Fatal(err)
	}
	got := protstore.ConfigFromRow(saved)
	if saved.Revision != 3 || len(got.Sources) != 2 || len(got.Policies) != 2 {
		t.Fatalf("interleaved save dropped managed items: rev=%d cfg=%+v", saved.Revision, got)
	}
	var rpIdx, userIdx = -1, -1
	for i := range got.Policies {
		if got.Policies[i].ID == "rp-pol-site1" {
			rpIdx = i
		}
		if got.Policies[i].ID == "user-pol-1" {
			userIdx = i
		}
	}
	if rpIdx < 0 || userIdx < 0 || got.Policies[userIdx].RequestThreshold != 20 {
		t.Fatalf("expected both managed and updated user policies: %+v", got.Policies)
	}

	// Tune managed policy on current revision to 300/1800.
	tuned := got
	tuned.Policies[rpIdx].RequestThreshold = 300
	tuned.Policies[rpIdx].BanDurationSec = 1800
	saved, err = SaveUserProtectionConfig(node, tuned)
	if err != nil {
		t.Fatal(err)
	}
	// Submitting revision 0 while current.Revision > 0 must not overwrite tuned thresholds.
	zeroRev := protstore.ConfigFromRow(saved)
	zeroRev.Revision = 0
	for i := range zeroRev.Policies {
		if zeroRev.Policies[i].ID == "rp-pol-site1" {
			zeroRev.Policies[i].RequestThreshold = 120
			zeroRev.Policies[i].BanDurationSec = 600
		}
	}
	merged, err := MergeUserProtectionConfig(node, zeroRev)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range merged.Policies {
		if p.ID == "rp-pol-site1" && (p.RequestThreshold != 300 || p.BanDurationSec != 1800) {
			t.Fatalf("revision 0 must not overwrite tuned managed policy: %+v", p)
		}
	}
}

func TestDeleteSiteWithFullQueuePersistsMarksFailedAndRetries(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-qf-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "qf.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	row1, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "qf.example.com", Upstream: "127.0.0.1:4900",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row1.Revision,
	})
	// Fill queue with 128 non-coalescing events.
	agent_runtime.RemoveV2EventQueue(node)
	for i := 1; i <= 128; i++ {
		if ev := agent_runtime.EnqueueV2Event(node, v2.MethodAgentPing, v2.PingParams{TaskID: uint(i)}); ev.ID == "" {
			t.Fatalf("failed to fill event queue at slot %d", i)
		}
	}
	row2, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: nil,
	})
	if err != nil {
		t.Fatalf("full queue after committed delete must return nil error with failed delivery, got: %v", err)
	}
	if row2.Revision != 2 || row2.DeliveryStatus != rpstore.DeliveryFailed || !strings.Contains(row2.DeliveryError, "队列已满") {
		t.Fatalf("unexpected rp row after full queue delete: %+v", row2)
	}
	if len(rpstore.ConfigFromRow(row2).Sites) != 0 {
		t.Fatalf("deleted site must be persisted: %+v", rpstore.ConfigFromRow(row2))
	}
	protRow, _ := protstore.GetConfig(node)
	if protRow == nil || protRow.DeliveryStatus != protstore.DeliveryFailed || len(protstore.ConfigFromRow(protRow).Policies) != 0 {
		t.Fatalf("linked protection row must be cleared and marked failed: %+v", protRow)
	}
	due, _ := rpstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("failed delivery row must stay in retry queue")
	}
}

func TestCompleteResultIgnoresSitelessOKOverFailedRow(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-sl-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "sl.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "sl.example.com", Upstream: "127.0.0.1:4950",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "sl.example.com", Status: v2.ReverseProxySiteActive}},
	})
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindCertReload, Status: v2.ReverseProxyStatusError,
		Error: "cert reload failed", Revision: row.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "sl.example.com", Status: v2.ReverseProxySiteError, Error: "cert reload failed"}},
	})
	// Siteless ok receipt for the same revision must not clear DeliveryFailed.
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
	})
	got, _ := rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryFailed || got.AppliedRevision != row.Revision {
		t.Fatalf("siteless ok must not overwrite failed row: %+v", got)
	}
	due, _ := rpstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("failed row must remain in retry queue")
	}
}

func TestCompleteResultRejectsStaleApplyOKAfterFailedCertReloadEvenWithSites(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-rf-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "rf.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "rf.example.com", Upstream: "127.0.0.1:4960",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	activeStatuses := []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "rf.example.com", Status: v2.ReverseProxySiteActive}}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
		SiteStatuses: activeStatuses,
	})
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindCertReload, Status: v2.ReverseProxyStatusError,
		Error: "state precheck failed", Revision: row.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "rf.example.com", Status: v2.ReverseProxySiteError, Error: "state precheck failed"}},
	})
	// Even with active site statuses, a stale apply ok must not clear DeliveryFailed before a retry is dispatched.
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
		SiteStatuses: activeStatuses,
	})
	got, _ := rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryFailed || got.DeliveryError != "state precheck failed" {
		t.Fatalf("stale apply ok with sites must not clear DeliveryFailed: %+v", got)
	}
	// Once a retry moves the row to DeliverySent, the ok receipt clears failure.
	if err := rpstore.MarkDelivery(node, rpstore.DeliverySent, "", 0); err != nil {
		t.Fatal(err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row.Revision,
		SiteStatuses: activeStatuses,
	})
	got, _ = rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryApplied || got.DeliveryError != "" {
		t.Fatalf("retry apply ok should mark applied: %+v", got)
	}
}

func TestStaleProtectionSaveDoesNotDisableAutoEnabledSwitch(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-sw-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "sw.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	// Request A reads rev 1 with protection disabled.
	if _, err := protstore.SaveConfig(node, v2.ProtectionConfig{
		Enabled:  false,
		Sources:  []v2.ProtectionLogSource{{ID: "user-src-1", Format: v2.ProtectionLogSSHD, Path: v2.ProtectionJournalSSHD, BindProtocol: "tcp", BindPort: "22"}},
		Policies: []v2.ProtectionPolicy{{ID: "user-pol-1", Name: "SSH", Enabled: true, Mode: v2.ProtectionModeEnforce, Protocol: "tcp", Port: "22", SourceID: "user-src-1"}},
	}); err != nil {
		t.Fatal(err)
	}
	protRow, _ := protstore.GetConfig(node)
	reqA := protstore.ConfigFromRow(protRow)
	reqA.Policies[0].Name = "SSH-renamed"

	// Request B adds a protected site, auto-enabling protection (rev 2).
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "sw.example.com", Upstream: "127.0.0.1:4970",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// Stale Request A must keep protection enabled while applying its user edit.
	saved, err := SaveUserProtectionConfig(node, reqA)
	if err != nil {
		t.Fatal(err)
	}
	got := protstore.ConfigFromRow(saved)
	if !got.Enabled || len(got.Policies) != 2 {
		t.Fatalf("stale save must not undo auto-enabled protection switch: %+v", got)
	}
	// Current-revision explicit disable must still work.
	cur := got
	cur.Enabled = false
	saved, err = SaveUserProtectionConfig(node, cur)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Enabled {
		t.Fatalf("current-revision explicit disable must take effect: %+v", saved)
	}
}

func TestSaveUserProtectionConfigWithFullQueuePersistsAndMarksFailed(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-pq-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "pq.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "site1", Enabled: true, Domain: "pq.example.com", Upstream: "127.0.0.1:4980",
			ListenPort: 443, DeployMode: v2.ReverseProxyDeployDirect,
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID, Protect: true,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	protRow, _ := protstore.GetConfig(node)
	cfg := protstore.ConfigFromRow(protRow)
	for i := range cfg.Policies {
		if cfg.Policies[i].ID == "rp-pol-site1" {
			cfg.Policies[i].RequestThreshold = 300
			cfg.Policies[i].BanDurationSec = 1800
		}
	}
	agent_runtime.RemoveV2EventQueue(node)
	for i := 1; i <= 128; i++ {
		if ev := agent_runtime.EnqueueV2Event(node, v2.MethodAgentPing, v2.PingParams{TaskID: uint(i)}); ev.ID == "" {
			t.Fatalf("failed to fill event queue at slot %d", i)
		}
	}
	saved, err := SaveUserProtectionConfig(node, cfg)
	if err != nil {
		t.Fatalf("full queue must return nil error after persisting: %v", err)
	}
	if saved.DeliveryStatus != protstore.DeliveryFailed || !strings.Contains(saved.DeliveryError, "队列已满") {
		t.Fatalf("expected failed delivery status with queue-full message, got %+v", saved)
	}
	got := protstore.ConfigFromRow(saved)
	var pol *v2.ProtectionPolicy
	for i := range got.Policies {
		if got.Policies[i].ID == "rp-pol-site1" {
			pol = &got.Policies[i]
		}
	}
	if pol == nil || pol.RequestThreshold != 300 || pol.BanDurationSec != 1800 {
		t.Fatalf("tuned thresholds must persist: %+v", pol)
	}
	due, _ := protstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("failed protection row must stay in retry queue")
	}
}

func TestDeleteLastWaitingCertSiteClearsSiteStatuses(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-dw-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "dw.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	row1, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "dw.example.com", Upstream: "127.0.0.1:4990",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row1.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "dw.example.com", Status: v2.ReverseProxySiteWaitingCert}},
	})
	row2, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy, Sites: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Even before agent confirms, View must filter out deleted sites.
	v, err := View(dbmodels.Client{UUID: node, Name: "n"})
	if err != nil {
		t.Fatal(err)
	}
	if got := v["site_statuses"].([]v2.ReverseProxySiteStatus); len(got) != 0 {
		t.Fatalf("view must filter deleted site statuses: %+v", got)
	}
	// Confirm delete with empty site statuses clears stored site_statuses_json.
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK, Revision: row2.Revision,
	})
	after, _ := rpstore.GetConfig(node)
	if got := rpstore.SiteStatusesFromRow(after); len(got) != 0 {
		t.Fatalf("stored site statuses must be cleared after last site deleted: %+v", got)
	}
}

func TestCompleteResultIgnoresOutOfOrderSameRevisionReceipt(t *testing.T) {
	node := newNode(t)
	st := nmstore.New(dbcore.GetDBInstance())
	certRow := &nmmodels.Certificate{
		ID: "nc-oo-" + uuid.NewString()[:8], NodeUUID: node,
		Domain: "oo.example.com", Source: nmmodels.CertSourceACME, Status: nmmodels.CertIssued,
	}
	if err := st.UpsertCert(certRow); err != nil {
		t.Fatal(err)
	}
	row, err := SaveConfig(node, v2.ReverseProxyConfig{
		Enabled: true, Engine: v2.ReverseProxyEngineCaddy,
		Sites: []v2.ReverseProxySite{{
			ID: "s1", Enabled: true, Domain: "oo.example.com", Upstream: "127.0.0.1:4995",
			CertMode: v2.ReverseProxyCertReuse, CertID: certRow.ID,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	takeReqID := func() string {
		evs := agent_runtime.TakeV2Events(node, nil, 10)
		for i := len(evs) - 1; i >= 0; i-- {
			if evs[i].Method == v2.MethodAgentReverseProxyApply {
				p := evs[i].Params.(v2.ReverseProxyApplyParams)
				agent_runtime.AckV2Events(node, []string{evs[i].ID})
				return p.RequestID
			}
		}
		t.Fatal("missing queued reverse proxy apply event")
		return ""
	}
	reqA := takeReqID()
	activeStatuses := []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "oo.example.com", Status: v2.ReverseProxySiteActive}}
	CompleteResult(node, v2.ReverseProxyResultParams{
		RequestID: reqA, Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK,
		Revision: row.Revision, SiteStatuses: activeStatuses,
	})
	CompleteResult(node, v2.ReverseProxyResultParams{
		Kind: v2.ReverseProxyKindCertReload, Status: v2.ReverseProxyStatusError,
		Error: "cert reload failed", Revision: row.Revision,
		SiteStatuses: []v2.ReverseProxySiteStatus{{ID: "s1", Domain: "oo.example.com", Status: v2.ReverseProxySiteError, Error: "cert reload failed"}},
	})
	// Retry B dispatches the same revision with a new RequestID.
	if err := rpstore.MarkDelivery(node, rpstore.DeliverySent, "", 0); err != nil {
		t.Fatal(err)
	}
	if err := DispatchApply(node, rpstore.ConfigFromRow(row), false); err != nil {
		t.Fatal(err)
	}
	reqB := takeReqID()
	if reqB == "" || reqB == reqA {
		t.Fatalf("expected distinct retry RequestID: reqA=%q reqB=%q", reqA, reqB)
	}
	// Late receipt for A must be ignored while B is in flight.
	CompleteResult(node, v2.ReverseProxyResultParams{
		RequestID: reqA, Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK,
		Revision: row.Revision, SiteStatuses: activeStatuses,
	})
	got, _ := rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliverySent {
		t.Fatalf("late same-revision receipt A must be ignored while B is sent: %+v", got)
	}
	due, _ := rpstore.DueClientUUIDs()
	found := false
	for _, id := range due {
		if id == node {
			found = true
		}
	}
	if !found {
		t.Fatal("row awaiting retry B must remain in retry queue")
	}
	// Receipt for B marks applied.
	CompleteResult(node, v2.ReverseProxyResultParams{
		RequestID: reqB, Kind: v2.ReverseProxyKindApply, Status: v2.ReverseProxyStatusOK,
		Revision: row.Revision, SiteStatuses: activeStatuses,
	})
	got, _ = rpstore.GetConfig(node)
	if got.DeliveryStatus != rpstore.DeliveryApplied {
		t.Fatalf("matching retry receipt B must mark applied: %+v", got)
	}
}

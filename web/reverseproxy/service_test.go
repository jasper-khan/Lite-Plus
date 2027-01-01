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

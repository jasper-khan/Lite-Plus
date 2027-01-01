package reverseproxy

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/cmd/flags"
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

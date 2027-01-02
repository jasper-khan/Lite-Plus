package reverseproxy

import (
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	protstore "github.com/nuomiiiii/lite/database/protection"
	rpstore "github.com/nuomiiiii/lite/database/reverseproxy"
	"github.com/nuomiiiii/lite/nodemgt/cert"
	"github.com/nuomiiiii/lite/nodemgt/control"
	nmmodels "github.com/nuomiiiii/lite/nodemgt/models"
	nmstore "github.com/nuomiiiii/lite/nodemgt/store"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils"
	agent_runtime "github.com/nuomiiiii/lite/web/agent"
	"github.com/nuomiiiii/lite/web/protection"
	"gorm.io/gorm"
)

const (
	managedSourcePrefix = "rp-src-"
	managedPolicyPrefix = "rp-pol-"
)

var defaultScanPaths = []string{"/.env", "/.git/*", "/wp-login.php", "/vendor/phpunit/*"}

func View(client models.Client) (map[string]any, error) {
	row, err := rpstore.EnsureConfig(client.UUID)
	if err != nil {
		return nil, err
	}
	cfg := rpstore.ConfigFromRow(row)
	cap := rpstore.CapabilityFromRow(row)
	rawStatuses := rpstore.SiteStatusesFromRow(row)
	liveSiteIDs := make(map[string]struct{}, len(cfg.Sites))
	for _, s := range cfg.Sites {
		liveSiteIDs[s.ID] = struct{}{}
	}
	statuses := make([]v2.ReverseProxySiteStatus, 0, len(rawStatuses))
	for _, st := range rawStatuses {
		if _, ok := liveSiteIDs[st.ID]; ok {
			statuses = append(statuses, st)
		}
	}

	st := nmstore.New(dbcore.GetDBInstance())
	cfToken, _ := st.GetSetting("cf_api_token")
	acmeEmail, _ := st.GetSetting("acme_email")
	roots, _ := st.ListRootCerts()
	rootViews := make([]map[string]any, 0, len(roots))
	for _, r := range roots {
		if !strings.EqualFold(r.Status, nmmodels.CertIssued) {
			continue
		}
		rootViews = append(rootViews, map[string]any{
			"id":         r.ID,
			"domain":     r.Domain,
			"status":     r.Status,
			"issuer":     r.Issuer,
			"not_after":  r.NotAfter,
			"auto_renew": r.AutoRenew,
		})
	}
	certs, _ := st.ListCerts(client.UUID)
	certViews := make([]map[string]any, 0, len(certs))
	for _, c := range certs {
		if c.Source == nmmodels.CertSourceFile {
			continue
		}
		certViews = append(certViews, map[string]any{
			"id":             c.ID,
			"domain":         c.Domain,
			"root_cert_id":   c.RootCertID,
			"share_domain":   c.ShareDomain,
			"cover_wildcard": c.CoverWildcard,
			"source":         c.Source,
			"status":         c.Status,
			"issuer":         c.Issuer,
			"not_after":      c.NotAfter,
			"auto_renew":     c.AutoRenew,
			"last_error":     c.LastError,
		})
	}
	groups, _ := protstore.ListGroups()
	groupViews := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		groupViews = append(groupViews, map[string]any{
			"id":      g.ID,
			"name":    g.Name,
			"enabled": g.Enabled,
		})
	}
	protView := map[string]any{
		"enabled":          false,
		"runtime_ready":    false,
		"runtime_enabled":  false,
		"delivery_status":  "",
		"delivery_error":   "",
		"revision":         uint64(0),
		"applied_revision": uint64(0),
		"policies":         map[string]any{},
	}
	if protRow, perr := protstore.GetConfig(client.UUID); perr == nil && protRow != nil {
		pcfg := protstore.ConfigFromRow(protRow)
		protCap := protstore.CapabilityFromRow(protRow)
		runtimeReady := protCap != nil && protCap.RuntimeReady && protCap.RuntimeEnabled
		policies := make(map[string]any)
		for _, pol := range pcfg.Policies {
			if !strings.HasPrefix(pol.ID, managedPolicyPrefix) {
				continue
			}
			siteID := strings.TrimPrefix(pol.ID, managedPolicyPrefix)
			policies[siteID] = map[string]any{
				"enabled": pol.Enabled,
				"mode":    pol.Mode,
			}
		}
		protView["enabled"] = pcfg.Enabled
		protView["runtime_ready"] = runtimeReady
		protView["runtime_enabled"] = runtimeReady
		protView["delivery_status"] = protRow.DeliveryStatus
		protView["delivery_error"] = protRow.DeliveryError
		protView["revision"] = protRow.Revision
		protView["applied_revision"] = protRow.AppliedRevision
		protView["policies"] = policies
	}
	return map[string]any{
		"uuid":                  client.UUID,
		"name":                  client.Name,
		"config":                cfg,
		"delivery_status":       row.DeliveryStatus,
		"delivery_error":        row.DeliveryError,
		"applied_revision":      row.AppliedRevision,
		"capability":            cap,
		"site_statuses":         statuses,
		"supported":             NodeSupports(client),
		"unavailable":           UnavailableReason(client),
		"linux":                 clientLooksLinux(client, cap),
		"cf_token_configured":   strings.TrimSpace(cfToken) != "",
		"acme_email_configured": strings.TrimSpace(acmeEmail) != "",
		"root_certs":            rootViews,
		"node_certs":            certViews,
		"protection_groups":     groupViews,
		"protection":            protView,
	}, nil
}

func SaveConfig(uuid string, cfg v2.ReverseProxyConfig) (*models.ClientReverseProxyConfig, error) {
	for i := range cfg.Sites {
		if strings.TrimSpace(cfg.Sites[i].ID) == "" {
			cfg.Sites[i].ID = utils.GenerateRandomString(12)
		}
	}
	normalized, err := v2.NormalizeReverseProxyConfig(cfg)
	if err != nil {
		return nil, err
	}
	// 03/06: serialize with protection saves per node and validate/write in one transaction.
	var row *models.ClientReverseProxyConfig
	var protRow *models.ClientProtectionConfig
	var protNext v2.ProtectionConfig
	var protDirty bool
	var certEnqueued bool
	var joinedGroup bool
	st := nmstore.New(dbcore.GetDBInstance())
	unlock := protstore.LockClient(uuid)
	txErr := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var terr error
		var groupIDsToJoin []string
		protNext, protDirty, groupIDsToJoin, terr = computeProtectionLinkageTx(tx, uuid, normalized)
		if terr != nil {
			return terr
		}
		txSt := nmstore.New(tx)
		plans, terr := planCerts(txSt, uuid, &normalized)
		if terr != nil {
			return terr
		}
		certEnqueued, terr = applyCertPlansTx(txSt, uuid, &normalized, plans)
		if terr != nil {
			return terr
		}
		row, terr = rpstore.SaveConfigTx(tx, uuid, normalized)
		if terr != nil {
			return terr
		}
		if protDirty {
			protRow, terr = protstore.SaveConfigTx(tx, uuid, protNext)
			if terr != nil {
				return fmt.Errorf("服务防护联动保存失败：%w", terr)
			}
		}
		for _, gid := range groupIDsToJoin {
			added, gerr := protstore.AddMemberTx(tx, gid, uuid)
			if gerr != nil {
				return gerr
			}
			if added {
				joinedGroup = true
			}
		}
		return nil
	})
	unlock()
	if txErr != nil {
		return nil, txErr
	}
	if certEnqueued {
		_ = control.PushPending(st, uuid)
	}
	normalized.Revision = row.Revision
	if protDirty && protRow != nil {
		_ = protection.DispatchSavedConfig(uuid, protRow, protNext)
	}
	if joinedGroup {
		protection.PushPending(uuid)
	}
	online := agent_runtime.IsAgentOnline(uuid)
	if err := DispatchApply(uuid, normalized, online); err != nil {
		if err == errQueueFull {
			// Changes are already committed; surface delivery failure without pretending save failed.
			_ = rpstore.MarkDelivery(uuid, rpstore.DeliveryFailed, err.Error(), 0)
		} else {
			_ = rpstore.MarkDelivery(uuid, rpstore.DeliveryQueued, "", 0)
		}
	} else {
		if latest, lerr := rpstore.GetConfig(uuid); lerr == nil && latest != nil && latest.Revision == row.Revision {
			if latest.DeliveryStatus == rpstore.DeliveryPending {
				status := rpstore.DeliveryQueued
				if online {
					status = rpstore.DeliverySent
				}
				_ = rpstore.MarkDelivery(uuid, status, "", 0)
			}
		}
	}
	if latest, lerr := rpstore.GetConfig(uuid); lerr == nil && latest != nil {
		row = latest
	}
	return row, nil
}

func Install(uuid, engine string) (v2.ReverseProxyResultParams, bool, error) {
	engine = strings.ToLower(strings.TrimSpace(engine))
	if !v2.ValidReverseProxyEngine(engine) {
		return v2.ReverseProxyResultParams{}, false, fmt.Errorf("不支持的反向代理引擎：%s", engine)
	}
	return DispatchInstall(uuid, engine)
}

func certCoversDomain(row *nmmodels.Certificate, domain string) bool {
	if row == nil {
		return false
	}
	if cert.NormalizeDomain(row.Domain) == domain {
		return true
	}
	if row.CoverWildcard || row.Source == nmmodels.CertSourceRoot {
		return cert.HostCovered(row.Domain, domain)
	}
	return false
}

type certPlanKind int

const (
	certPlanReuseNode certPlanKind = iota
	certPlanReuseRoot
	certPlanIssueNew
	certPlanIssueRenew
	certPlanIssueExisting
)

type certPlan struct {
	siteIndex  int
	kind       certPlanKind
	nodeCert   *nmmodels.Certificate
	root       *nmmodels.RootCertificate
	certKey    string
	bindingKey string
	autoRenew  bool
}

func planCerts(st *nmstore.Store, nodeUUID string, cfg *v2.ReverseProxyConfig) ([]certPlan, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	existingCerts, err := st.ListCerts(nodeUUID)
	if err != nil {
		return nil, err
	}
	hasIssueSite := false
	for _, s := range cfg.Sites {
		if s.Enabled && s.CertMode == v2.ReverseProxyCertIssue {
			hasIssueSite = true
			break
		}
	}
	if hasIssueSite {
		token, _ := st.GetSetting("cf_api_token")
		email, _ := st.GetSetting("acme_email")
		if strings.TrimSpace(token) == "" || strings.TrimSpace(email) == "" {
			return nil, fmt.Errorf("主控尚未配置 Cloudflare API Token 或 ACME 邮箱，无法申请证书")
		}
	}
	now := time.Now().UTC()
	plans := make([]certPlan, 0, len(cfg.Sites))
	for i := range cfg.Sites {
		site := &cfg.Sites[i]
		if !site.Enabled {
			continue
		}
		switch site.CertMode {
		case v2.ReverseProxyCertReuse:
			if site.CertID == "" {
				return nil, fmt.Errorf("站点 %s 请选择要复用的证书", site.Domain)
			}
			nodeCert, gerr := st.GetCert(site.CertID)
			if gerr == nil && nodeCert != nil {
				if nodeCert.NodeUUID != nodeUUID || nodeCert.Source == nmmodels.CertSourceFile {
					return nil, fmt.Errorf("站点 %s 所选证书不属于当前节点或不可复用", site.Domain)
				}
				if !certCoversDomain(nodeCert, site.Domain) {
					return nil, fmt.Errorf("站点 %s 所选证书不覆盖该域名", site.Domain)
				}
				bindingKey := "cert:" + nodeCert.ID
				if nodeCert.RootCertID != "" {
					bindingKey = "root:" + nodeCert.RootCertID
				}
				plans = append(plans, certPlan{
					siteIndex:  i,
					kind:       certPlanReuseNode,
					nodeCert:   nodeCert,
					certKey:    cert.FileKey(nodeCert.Domain),
					bindingKey: bindingKey,
				})
				continue
			}
			if gerr != nil && !errors.Is(gerr, nmstore.ErrNotFound) {
				return nil, gerr
			}
			root, rerr := st.GetRootCert(site.CertID)
			if rerr != nil {
				if errors.Is(rerr, nmstore.ErrNotFound) {
					return nil, fmt.Errorf("站点 %s 所选证书不存在", site.Domain)
				}
				return nil, rerr
			}
			if !strings.EqualFold(root.Status, nmmodels.CertIssued) {
				return nil, fmt.Errorf("站点 %s 所选根证书尚未签发完成", site.Domain)
			}
			if !cert.HostCovered(root.Domain, site.Domain) {
				return nil, fmt.Errorf("站点 %s 不在根证书 %s 覆盖范围内", site.Domain, root.Domain)
			}
			var child *nmmodels.Certificate
			for j := range existingCerts {
				if existingCerts[j].RootCertID == root.ID {
					c := existingCerts[j]
					child = &c
					break
				}
			}
			plans = append(plans, certPlan{
				siteIndex:  i,
				kind:       certPlanReuseRoot,
				nodeCert:   child,
				root:       root,
				certKey:    cert.FileKey(root.Domain),
				bindingKey: "root:" + root.ID,
			})

		case v2.ReverseProxyCertIssue:
			var target *nmmodels.Certificate
			for j := range existingCerts {
				c := existingCerts[j]
				if c.Source == nmmodels.CertSourceACME && cert.NormalizeDomain(c.Domain) == site.Domain {
					target = &c
					break
				}
			}
			if target != nil {
				unexpired := target.NotAfter == nil || target.NotAfter.After(now)
				if strings.EqualFold(target.Status, nmmodels.CertIssued) && unexpired {
					plans = append(plans, certPlan{
						siteIndex:  i,
						kind:       certPlanIssueExisting,
						nodeCert:   target,
						certKey:    cert.FileKey(target.Domain),
						bindingKey: "cert:" + target.ID,
						autoRenew:  true,
					})
					continue
				}
				if strings.EqualFold(target.Status, nmmodels.CertPending) {
					plans = append(plans, certPlan{
						siteIndex:  i,
						kind:       certPlanIssueExisting,
						nodeCert:   target,
						certKey:    cert.FileKey(target.Domain),
						bindingKey: "cert:" + target.ID,
						autoRenew:  target.AutoRenew,
					})
					continue
				}
				plans = append(plans, certPlan{
					siteIndex:  i,
					kind:       certPlanIssueRenew,
					nodeCert:   target,
					certKey:    cert.FileKey(target.Domain),
					bindingKey: "cert:" + target.ID,
					autoRenew:  true,
				})
				continue
			}
			plans = append(plans, certPlan{
				siteIndex:  i,
				kind:       certPlanIssueNew,
				certKey:    cert.FileKey(site.Domain),
				bindingKey: "new-acme:" + site.Domain,
				autoRenew:  true,
			})
		}
	}
	// 04: sites sharing one file key with different cert bindings would
	// overwrite each other's files on the node.
	type binding struct {
		key    string
		domain string
	}
	seen := make(map[string]binding, len(plans))
	for _, p := range plans {
		if p.certKey == "" {
			continue
		}
		domain := cfg.Sites[p.siteIndex].Domain
		if prev, ok := seen[p.certKey]; ok {
			if prev.key != p.bindingKey {
				return nil, fmt.Errorf("站点 %s 与 %s 共用证书文件 %s 但绑定了不同的证书，请为它们选择同一张证书", prev.domain, domain, p.certKey)
			}
			continue
		}
		seen[p.certKey] = binding{key: p.bindingKey, domain: domain}
	}
	return plans, nil
}

func applyCertPlansTx(txSt *nmstore.Store, nodeUUID string, cfg *v2.ReverseProxyConfig, plans []certPlan) (bool, error) {
	enqueued := false
	rootChildren := map[string]*nmmodels.Certificate{}
	rootPushed := map[string]bool{}
	acmeIssued := map[string]*nmmodels.Certificate{}
	for _, p := range plans {
		site := &cfg.Sites[p.siteIndex]
		switch p.kind {
		case certPlanReuseNode:
			site.CertKey = p.certKey
		case certPlanReuseRoot:
			child := rootChildren[p.root.ID]
			if child == nil {
				child = p.nodeCert
			}
			if child != nil {
				if child.Fingerprint != p.root.Fingerprint && !rootPushed[p.root.ID] {
					if err := control.EnqueuePushRootToNode(txSt, p.root, child); err != nil {
						return false, fmt.Errorf("站点 %s 推送根证书失败：%w", site.Domain, err)
					}
					enqueued = true
					rootPushed[p.root.ID] = true
					child.Fingerprint = p.root.Fingerprint
					child.NotAfter = p.root.NotAfter
					child.Issuer = p.root.Issuer
					child.Status = nmmodels.CertIssued
					child.LastError = ""
					if err := txSt.UpsertCert(child); err != nil {
						return false, err
					}
				}
			} else {
				child = &nmmodels.Certificate{NodeUUID: nodeUUID}
				if err := control.EnqueueDeployRootToNode(txSt, p.root, child, site.Domain); err != nil {
					return false, fmt.Errorf("站点 %s 下发根证书失败：%w", site.Domain, err)
				}
				enqueued = true
				rootPushed[p.root.ID] = true
			}
			rootChildren[p.root.ID] = child
			site.CertID = child.ID
			site.CertKey = p.certKey
		case certPlanIssueExisting:
			if p.autoRenew && !p.nodeCert.AutoRenew {
				p.nodeCert.AutoRenew = true
				if err := txSt.UpsertCert(p.nodeCert); err != nil {
					return false, err
				}
			}
			site.CertID = p.nodeCert.ID
			site.CertKey = p.certKey
		case certPlanIssueRenew:
			p.nodeCert.AutoRenew = true
			if err := control.EnqueueRequestACME(txSt, p.nodeCert, false); err != nil {
				return false, fmt.Errorf("站点 %s 申请证书失败：%w", site.Domain, err)
			}
			enqueued = true
			site.CertID = p.nodeCert.ID
			site.CertKey = p.certKey
		case certPlanIssueNew:
			if existing := acmeIssued[site.Domain]; existing != nil {
				site.CertID = existing.ID
				site.CertKey = p.certKey
				continue
			}
			target := &nmmodels.Certificate{
				NodeUUID:      nodeUUID,
				Domain:        site.Domain,
				CoverWildcard: false,
				Source:        nmmodels.CertSourceACME,
				AutoRenew:     true,
			}
			if err := control.EnqueueRequestACME(txSt, target, false); err != nil {
				return false, fmt.Errorf("站点 %s 申请证书失败：%w", site.Domain, err)
			}
			enqueued = true
			acmeIssued[site.Domain] = target
			site.CertID = target.ID
			site.CertKey = p.certKey
		}
	}
	return enqueued, nil
}

func computeProtectionLinkage(uuid string, cfg v2.ReverseProxyConfig) (v2.ProtectionConfig, bool, []string, error) {
	return computeProtectionLinkageTx(dbcore.GetDBInstance(), uuid, cfg)
}

func computeProtectionLinkageTx(tx *gorm.DB, uuid string, cfg v2.ReverseProxyConfig) (v2.ProtectionConfig, bool, []string, error) {
	protRow, err := protstore.GetConfigTx(tx, uuid)
	if err != nil {
		return v2.ProtectionConfig{}, false, nil, err
	}
	protCfg := protstore.ConfigFromRow(protRow)
	hadManaged := false
	userSources := make([]v2.ProtectionLogSource, 0, len(protCfg.Sources))
	for _, src := range protCfg.Sources {
		if strings.HasPrefix(src.ID, managedSourcePrefix) {
			hadManaged = true
			continue
		}
		userSources = append(userSources, src)
	}
	userPolicies := make([]v2.ProtectionPolicy, 0, len(protCfg.Policies))
	existingManagedPolicies := map[string]v2.ProtectionPolicy{}
	for _, pol := range protCfg.Policies {
		if strings.HasPrefix(pol.ID, managedPolicyPrefix) {
			hadManaged = true
			existingManagedPolicies[pol.ID] = pol
			continue
		}
		userPolicies = append(userPolicies, pol)
	}

	nextSources := append([]v2.ProtectionLogSource(nil), userSources...)
	nextPolicies := append([]v2.ProtectionPolicy(nil), userPolicies...)
	wantManaged := false
	wantEnabled := false
	joinedSeen := map[string]struct{}{}
	var groupIDsToJoin []string

	format := v2.ProtectionLogNginxJSON
	logPath := v2.ReverseProxyNginxAccessLog
	if cfg.Engine == v2.ReverseProxyEngineCaddy {
		format = v2.ProtectionLogCaddyJSON
		logPath = v2.ReverseProxyCaddyAccessLog
	}

	for _, site := range cfg.Sites {
		if !site.Protect {
			continue
		}
		wantManaged = true
		if gid := strings.TrimSpace(site.ProtectionGroupID); gid != "" {
			if _, seen := joinedSeen[gid]; !seen {
				joinedSeen[gid] = struct{}{}
				if !protstore.IsMemberTx(tx, gid, uuid) {
					group, gerr := protstore.GetGroupTx(tx, gid)
					if gerr != nil {
						return v2.ProtectionConfig{}, false, nil, gerr
					}
					if group == nil {
						return v2.ProtectionConfig{}, false, nil, fmt.Errorf("联动组不存在：%s", gid)
					}
					groupIDsToJoin = append(groupIDsToJoin, gid)
				}
			}
		}
		siteActive := cfg.Enabled && site.Enabled
		if siteActive {
			wantEnabled = true
		}
		srcID := managedSourcePrefix + site.ID
		polID := managedPolicyPrefix + site.ID
		portStr := strconv.Itoa(site.ListenPort)
		nextSources = append(nextSources, v2.ProtectionLogSource{
			ID:           srcID,
			Format:       format,
			Path:         logPath,
			DeployMode:   site.DeployMode,
			HostFilter:   site.Domain,
			BindProtocol: v2.FirewallProtoTCP,
			BindPort:     portStr,
		})
		var pol v2.ProtectionPolicy
		if prev, exists := existingManagedPolicies[polID]; exists {
			pol = prev
			pol.Name = "反代 · " + site.Domain
			pol.Enabled = siteActive
			pol.Protocol = v2.FirewallProtoTCP
			pol.Port = portStr
			pol.SourceID = srcID
			pol.GroupID = strings.TrimSpace(site.ProtectionGroupID)
		} else {
			mode := v2.ProtectionModeEnforce
			if site.DeployMode == v2.ReverseProxyDeployProxy {
				mode = v2.ProtectionModeObserve
			}
			pol = v2.ProtectionPolicy{
				ID:               polID,
				Name:             "反代 · " + site.Domain,
				Enabled:          siteActive,
				Mode:             mode,
				Protocol:         v2.FirewallProtoTCP,
				Port:             portStr,
				BanDurationSec:   v2.ProtectionDefaultBanSec,
				GroupID:          strings.TrimSpace(site.ProtectionGroupID),
				RequestWindowSec: 60,
				RequestThreshold: 120,
				PathWindowSec:    60,
				PathThreshold:    5,
				Paths:            append([]string(nil), defaultScanPaths...),
				SourceID:         srcID,
			}
		}
		if site.DeployMode == v2.ReverseProxyDeployProxy {
			pol.Mode = v2.ProtectionModeObserve
		}
		nextPolicies = append(nextPolicies, pol)
	}

	if !hadManaged && !wantManaged {
		return protCfg, false, groupIDsToJoin, nil
	}
	nextEnabled := protCfg.Enabled
	if wantEnabled && !nextEnabled {
		nextEnabled = true
	}
	if nextEnabled == protCfg.Enabled &&
		reflect.DeepEqual(protCfg.Sources, nextSources) &&
		reflect.DeepEqual(protCfg.Policies, nextPolicies) {
		return protCfg, false, groupIDsToJoin, nil
	}
	protCfg.Enabled = nextEnabled
	protCfg.Sources = nextSources
	protCfg.Policies = nextPolicies
	if _, err := protection.NormalizeConfig(protCfg); err != nil {
		return v2.ProtectionConfig{}, false, nil, fmt.Errorf("服务防护联动校验失败：%w", err)
	}
	return protCfg, true, groupIDsToJoin, nil
}

// MergeUserProtectionConfig guards the protection save path: structural fields
// of reverse-proxy managed sources and policies stay owned by reverse-proxy,
// while current-revision edits may tune thresholds, ban duration and paths.
func MergeUserProtectionConfig(uuid string, cfg v2.ProtectionConfig) (v2.ProtectionConfig, error) {
	row, err := protstore.GetConfig(uuid)
	if err != nil {
		return cfg, err
	}
	return mergeUserProtectionConfig(protstore.ConfigFromRow(row), cfg), nil
}

// SaveUserProtectionConfig re-reads, merges, normalizes and saves protection
// config under the per-node lock so interleaved reverse-proxy saves never drop
// managed sources or policies.
func SaveUserProtectionConfig(uuid string, incoming v2.ProtectionConfig) (*models.ClientProtectionConfig, error) {
	var savedRow *models.ClientProtectionConfig
	var normalized v2.ProtectionConfig
	unlock := protstore.LockClient(uuid)
	txErr := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		row, err := protstore.GetConfigTx(tx, uuid)
		if err != nil {
			return err
		}
		merged := mergeUserProtectionConfig(protstore.ConfigFromRow(row), incoming)
		normalized, err = protection.NormalizeConfig(merged)
		if err != nil {
			return err
		}
		if !normalized.Enabled {
			normalized.RuntimeEnabled = false
		}
		savedRow, err = protstore.SaveConfigTx(tx, uuid, normalized)
		return err
	})
	unlock()
	if txErr != nil {
		return nil, txErr
	}
	if err := protection.DispatchSavedConfig(uuid, savedRow, normalized); err != nil {
		// Changes are already committed; surface delivery failure on the row without pretending save failed.
		if err.Error() != errQueueFull.Error() {
			return savedRow, err
		}
	}
	if latest, lerr := protstore.GetConfig(uuid); lerr == nil && latest != nil {
		savedRow = latest
	}
	return savedRow, nil
}

func mergeUserProtectionConfig(current, cfg v2.ProtectionConfig) v2.ProtectionConfig {
	stale := current.Revision > 0 && (cfg.Revision == 0 || cfg.Revision < current.Revision)
	allowTuning := !stale
	hasActiveManagedPolicy := false
	for _, pol := range current.Policies {
		if strings.HasPrefix(pol.ID, managedPolicyPrefix) && pol.Enabled {
			hasActiveManagedPolicy = true
			break
		}
	}
	// A stale protection form must not silently undo an auto-enable performed by a newer reverse-proxy save.
	if stale && current.Enabled && !cfg.Enabled && hasActiveManagedPolicy {
		cfg.Enabled = true
		if current.RuntimeEnabled {
			cfg.RuntimeEnabled = true
		}
	}
	userSources := make([]v2.ProtectionLogSource, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		if strings.HasPrefix(src.ID, managedSourcePrefix) {
			continue
		}
		userSources = append(userSources, src)
	}
	userPolicies := make([]v2.ProtectionPolicy, 0, len(cfg.Policies))
	incomingManaged := map[string]v2.ProtectionPolicy{}
	for _, pol := range cfg.Policies {
		if strings.HasPrefix(pol.ID, managedPolicyPrefix) {
			incomingManaged[pol.ID] = pol
			continue
		}
		userPolicies = append(userPolicies, pol)
	}
	liveSourceByID := map[string]v2.ProtectionLogSource{}
	for _, src := range current.Sources {
		if strings.HasPrefix(src.ID, managedSourcePrefix) {
			userSources = append(userSources, src)
			liveSourceByID[src.ID] = src
		}
	}
	for _, curPol := range current.Policies {
		if !strings.HasPrefix(curPol.ID, managedPolicyPrefix) {
			continue
		}
		if allowTuning {
			if inc, ok := incomingManaged[curPol.ID]; ok {
				curPol.Mode = inc.Mode
				curPol.BanDurationSec = inc.BanDurationSec
				curPol.SynRate = inc.SynRate
				curPol.SynBurst = inc.SynBurst
				curPol.ConnLimit = inc.ConnLimit
				curPol.RequestWindowSec = inc.RequestWindowSec
				curPol.RequestThreshold = inc.RequestThreshold
				curPol.PathWindowSec = inc.PathWindowSec
				curPol.PathThreshold = inc.PathThreshold
				curPol.Paths = inc.Paths
				curPol.PathStatus = inc.PathStatus
				if src, ok := liveSourceByID[curPol.SourceID]; ok && src.DeployMode == v2.ReverseProxyDeployProxy {
					curPol.Mode = v2.ProtectionModeObserve
				}
			}
		}
		userPolicies = append(userPolicies, curPol)
	}
	cfg.Sources = userSources
	cfg.Policies = userPolicies
	return cfg
}

func clientLooksLinux(client models.Client, cap *v2.ReverseProxyCapability) bool {
	if cap != nil {
		return cap.Linux
	}
	osName := strings.ToLower(client.OS)
	if osName == "" {
		return false
	}
	if strings.Contains(osName, "windows") || strings.Contains(osName, "darwin") || strings.Contains(osName, "macos") {
		return false
	}
	return true
}

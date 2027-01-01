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
	statuses := rpstore.SiteStatusesFromRow(row)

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
	protView := map[string]any{"enabled": false, "runtime_enabled": false, "delivery_status": ""}
	if protRow, perr := protstore.GetConfig(client.UUID); perr == nil && protRow != nil {
		pcfg := protstore.ConfigFromRow(protRow)
		protView["enabled"] = pcfg.Enabled
		protView["runtime_enabled"] = pcfg.RuntimeEnabled
		protView["delivery_status"] = protRow.DeliveryStatus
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
	// 03: validate the protection linkage before anything persists, so a
	// rejected save (e.g. a manual policy referencing a managed source)
	// leaves sites, protection config and the retry queue untouched.
	protNext, protDirty, err := computeProtectionLinkage(uuid, normalized)
	if err != nil {
		return nil, err
	}
	st := nmstore.New(dbcore.GetDBInstance())
	if err := orchestrateCerts(st, uuid, &normalized); err != nil {
		return nil, err
	}
	// 04: sites sharing one file key with different cert bindings would
	// overwrite each other's files on the node.
	if err := validateSiteCertKeys(normalized); err != nil {
		return nil, err
	}
	row, err := rpstore.SaveConfig(uuid, normalized)
	if err != nil {
		return nil, err
	}
	normalized.Revision = row.Revision
	if protDirty {
		if _, err := protection.SaveConfig(uuid, protNext); err != nil {
			return row, fmt.Errorf("服务防护联动保存失败：%w", err)
		}
	}
	online := agent_runtime.IsAgentOnline(uuid)
	if err := DispatchApply(uuid, normalized, online); err != nil {
		if err == errQueueFull {
			_ = rpstore.MarkDelivery(uuid, rpstore.DeliveryFailed, err.Error(), 0)
			return row, err
		}
		_ = rpstore.MarkDelivery(uuid, rpstore.DeliveryQueued, "", 0)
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

func orchestrateCerts(st *nmstore.Store, nodeUUID string, cfg *v2.ReverseProxyConfig) error {
	if !cfg.Enabled {
		return nil
	}
	now := time.Now().UTC()
	for i := range cfg.Sites {
		site := &cfg.Sites[i]
		if !site.Enabled {
			continue
		}
		switch site.CertMode {
		case v2.ReverseProxyCertReuse:
			if site.CertID == "" {
				return fmt.Errorf("站点 %s 请选择要复用的证书", site.Domain)
			}
			nodeCert, err := st.GetCert(site.CertID)
			if err == nil && nodeCert != nil {
				if nodeCert.NodeUUID != nodeUUID || nodeCert.Source == nmmodels.CertSourceFile {
					return fmt.Errorf("站点 %s 所选证书不属于当前节点或不可复用", site.Domain)
				}
				if !certCoversDomain(nodeCert, site.Domain) {
					return fmt.Errorf("站点 %s 所选证书不覆盖该域名", site.Domain)
				}
				site.CertKey = cert.FileKey(nodeCert.Domain)
				continue
			}
			if err != nil && !errors.Is(err, nmstore.ErrNotFound) {
				return err
			}
			root, err := st.GetRootCert(site.CertID)
			if err != nil {
				if errors.Is(err, nmstore.ErrNotFound) {
					return fmt.Errorf("站点 %s 所选证书不存在", site.Domain)
				}
				return err
			}
			if !strings.EqualFold(root.Status, nmmodels.CertIssued) {
				return fmt.Errorf("站点 %s 所选根证书尚未签发完成", site.Domain)
			}
			if !cert.HostCovered(root.Domain, site.Domain) {
				return fmt.Errorf("站点 %s 不在根证书 %s 覆盖范围内", site.Domain, root.Domain)
			}
			existingCerts, err := st.ListCerts(nodeUUID)
			if err != nil {
				return err
			}
			var child *nmmodels.Certificate
			for j := range existingCerts {
				if existingCerts[j].RootCertID == root.ID {
					child = &existingCerts[j]
					break
				}
			}
			if child != nil {
				if child.Fingerprint != root.Fingerprint {
					if err := control.PushRootToNode(st, root, child); err != nil {
						return fmt.Errorf("站点 %s 推送根证书失败：%w", site.Domain, err)
					}
					child.Fingerprint = root.Fingerprint
					child.NotAfter = root.NotAfter
					child.Issuer = root.Issuer
					child.Status = nmmodels.CertIssued
					child.LastError = ""
					_ = st.UpsertCert(child)
				}
			} else {
				child = &nmmodels.Certificate{NodeUUID: nodeUUID}
				if err := control.DeployRootToNode(st, root, child, site.Domain); err != nil {
					return fmt.Errorf("站点 %s 下发根证书失败：%w", site.Domain, err)
				}
			}
			site.CertID = child.ID
			site.CertKey = cert.FileKey(root.Domain)

		case v2.ReverseProxyCertIssue:
			token, _ := st.GetSetting("cf_api_token")
			email, _ := st.GetSetting("acme_email")
			if strings.TrimSpace(token) == "" || strings.TrimSpace(email) == "" {
				return fmt.Errorf("主控尚未配置 Cloudflare API Token 或 ACME 邮箱，无法申请证书")
			}
			existingCerts, err := st.ListCerts(nodeUUID)
			if err != nil {
				return err
			}
			var target *nmmodels.Certificate
			for j := range existingCerts {
				c := &existingCerts[j]
				if c.Source == nmmodels.CertSourceACME && cert.NormalizeDomain(c.Domain) == site.Domain {
					target = c
					break
				}
			}
		if target != nil {
			unexpired := target.NotAfter == nil || target.NotAfter.After(now)
			if strings.EqualFold(target.Status, nmmodels.CertIssued) && unexpired {
				// 04: an RP site in issue mode promises auto renewal; a
				// matching existing cert must not silently stay opt-out.
				if !target.AutoRenew {
					target.AutoRenew = true
					if err := st.UpsertCert(target); err != nil {
						return err
					}
				}
				site.CertID = target.ID
				site.CertKey = cert.FileKey(target.Domain)
				continue
				}
				if strings.EqualFold(target.Status, nmmodels.CertPending) {
					site.CertID = target.ID
					site.CertKey = cert.FileKey(target.Domain)
					continue
				}
				target.AutoRenew = true
			} else {
				target = &nmmodels.Certificate{
					NodeUUID:      nodeUUID,
					Domain:        site.Domain,
					CoverWildcard: false,
					Source:        nmmodels.CertSourceACME,
					AutoRenew:     true,
				}
			}
			if err := control.RequestACME(st, target, false); err != nil {
				return fmt.Errorf("站点 %s 申请证书失败：%w", site.Domain, err)
			}
			site.CertID = target.ID
			site.CertKey = cert.FileKey(target.Domain)
		}
	}
	return nil
}

func computeProtectionLinkage(uuid string, cfg v2.ReverseProxyConfig) (v2.ProtectionConfig, bool, error) {
	protRow, err := protstore.GetConfig(uuid)
	if err != nil {
		return v2.ProtectionConfig{}, false, err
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
		// 05: a group the node has not joined would be silently dropped on
		// the next group hit; join it instead so display matches reality.
		if gid := strings.TrimSpace(site.ProtectionGroupID); gid != "" {
			if err := ensureGroupMembership(gid, uuid); err != nil {
				return v2.ProtectionConfig{}, false, err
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
		return protCfg, false, nil
	}
	nextEnabled := protCfg.Enabled
	if wantEnabled && !nextEnabled {
		nextEnabled = true
	}
	if nextEnabled == protCfg.Enabled &&
		reflect.DeepEqual(protCfg.Sources, nextSources) &&
		reflect.DeepEqual(protCfg.Policies, nextPolicies) {
		return protCfg, false, nil
	}
	protCfg.Enabled = nextEnabled
	protCfg.Sources = nextSources
	protCfg.Policies = nextPolicies
	if _, err := protection.NormalizeConfig(protCfg); err != nil {
		return v2.ProtectionConfig{}, false, fmt.Errorf("服务防护联动校验失败：%w", err)
	}
	return protCfg, true, nil
}

func ensureGroupMembership(groupID, uuid string) error {
	if protstore.IsMember(groupID, uuid) {
		return nil
	}
	group, err := protstore.GetGroup(groupID)
	if err != nil {
		return err
	}
	if group == nil {
		return fmt.Errorf("联动组不存在：%s", groupID)
	}
	members, err := protstore.ListMembers(groupID)
	if err != nil {
		return err
	}
	uuids := make([]string, 0, len(members)+1)
	for _, member := range members {
		uuids = append(uuids, member.Client)
	}
	uuids = append(uuids, uuid)
	return protstore.ReplaceMembers(groupID, uuids)
}

// validateSiteCertKeys rejects two enabled sites resolving to the same file
// key with different cert bindings (e.g. a single-domain cert and a same-root
// wildcard both keyed "example.com"): they would overwrite each other.
func validateSiteCertKeys(cfg v2.ReverseProxyConfig) error {
	type binding struct {
		certID string
		domain string
	}
	seen := make(map[string]binding, len(cfg.Sites))
	for _, site := range cfg.Sites {
		if !site.Enabled || site.CertKey == "" {
			continue
		}
		b := binding{certID: site.CertID, domain: site.Domain}
		if prev, ok := seen[site.CertKey]; ok {
			if prev.certID != b.certID {
				return fmt.Errorf("站点 %s 与 %s 共用证书文件 %s 但绑定了不同的证书，请为它们选择同一张证书", prev.domain, b.domain, site.CertKey)
			}
			continue
		}
		seen[site.CertKey] = b
	}
	return nil
}

// MergeUserProtectionConfig guards the protection save path: managed
// reverse-proxy sources and policies are owned by the reverse-proxy flow, so
// a stale protection page can never drop or overwrite them.
func MergeUserProtectionConfig(uuid string, cfg v2.ProtectionConfig) (v2.ProtectionConfig, error) {
	row, err := protstore.GetConfig(uuid)
	if err != nil {
		return cfg, err
	}
	current := protstore.ConfigFromRow(row)
	userSources := make([]v2.ProtectionLogSource, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		if strings.HasPrefix(src.ID, managedSourcePrefix) {
			continue
		}
		userSources = append(userSources, src)
	}
	userPolicies := make([]v2.ProtectionPolicy, 0, len(cfg.Policies))
	for _, pol := range cfg.Policies {
		if strings.HasPrefix(pol.ID, managedPolicyPrefix) {
			continue
		}
		userPolicies = append(userPolicies, pol)
	}
	for _, src := range current.Sources {
		if strings.HasPrefix(src.ID, managedSourcePrefix) {
			userSources = append(userSources, src)
		}
	}
	for _, pol := range current.Policies {
		if strings.HasPrefix(pol.ID, managedPolicyPrefix) {
			userPolicies = append(userPolicies, pol)
		}
	}
	cfg.Sources = userSources
	cfg.Policies = userPolicies
	return cfg, nil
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

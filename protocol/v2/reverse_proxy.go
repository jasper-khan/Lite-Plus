package v2

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	CapabilityReverseProxy = "reverse_proxy"
	ReverseProxyVersion    = 1

	MethodAgentReverseProxyPrecheck = "agent.reverseProxy.precheck"
	MethodAgentReverseProxyInstall  = "agent.reverseProxy.install"
	MethodAgentReverseProxyApply    = "agent.reverseProxy.apply"
	MethodAgentReverseProxyResult   = "agent.reverseProxy.result"

	ReverseProxyKindPrecheck   = "precheck"
	ReverseProxyKindInstall    = "install"
	ReverseProxyKindApply      = "apply"
	ReverseProxyKindCertReload = "cert_reload"

	ReverseProxyStatusOK          = "ok"
	ReverseProxyStatusError       = "error"
	ReverseProxyStatusUnsupported = "unsupported"

	ReverseProxyEngineCaddy = "caddy"
	ReverseProxyEngineNginx = "nginx"

	ReverseProxyDeployDirect = "direct"
	ReverseProxyDeployProxy  = "proxy"

	ReverseProxyCertReuse = "reuse"
	ReverseProxyCertIssue = "issue"

	ReverseProxySiteActive      = "active"
	ReverseProxySiteWaitingCert = "waiting_cert"
	ReverseProxySiteDisabled    = "disabled"
	ReverseProxySiteError       = "error"

	ReverseProxyCaddyAccessLog = "/var/log/lite-plus-proxy/caddy-access.json"
	ReverseProxyNginxAccessLog = "/var/log/lite-plus-proxy/nginx-access.json"
)

type ReverseProxySite struct {
	ID                string `json:"id"`
	Enabled           bool   `json:"enabled"`
	Domain            string `json:"domain"`
	Upstream          string `json:"upstream"`
	ListenPort        int    `json:"listen_port"`
	RedirectHTTP      bool   `json:"redirect_http"`
	DeployMode        string `json:"deploy_mode"`
	CertMode          string `json:"cert_mode"`
	CertID            string `json:"cert_id,omitempty"`
	CertKey           string `json:"cert_key,omitempty"`
	Protect           bool   `json:"protect"`
	ProtectionGroupID string `json:"protection_group_id,omitempty"`
}

type ReverseProxyConfig struct {
	Revision uint64             `json:"revision"`
	Enabled  bool               `json:"enabled"`
	Engine   string             `json:"engine"`
	Sites    []ReverseProxySite `json:"sites,omitempty"`
}

type ReverseProxyEngineInfo struct {
	Installed    bool   `json:"installed"`
	Version      string `json:"version,omitempty"`
	Active       bool   `json:"active"`
	Enabled      bool   `json:"enabled"`
	BinPath      string `json:"bin_path,omitempty"`
	ConfigPath   string `json:"config_path,omitempty"`
	ConfigExists bool   `json:"config_exists"`
	Warning      string `json:"warning,omitempty"`
}

type ReverseProxyPortInfo struct {
	Port    int    `json:"port"`
	InUse   bool   `json:"in_use"`
	Process string `json:"process,omitempty"`
}

type ReverseProxyCapability struct {
	Platform       string                 `json:"platform"`
	Linux          bool                   `json:"linux"`
	Privileged     bool                   `json:"privileged"`
	PackageManager string                 `json:"package_manager,omitempty"`
	Caddy          ReverseProxyEngineInfo `json:"caddy"`
	Nginx          ReverseProxyEngineInfo `json:"nginx"`
	Ports          []ReverseProxyPortInfo `json:"ports,omitempty"`
	ActiveEngine   string                 `json:"active_engine,omitempty"`
	Missing        []string               `json:"missing,omitempty"`
	ManualHints    []string               `json:"manual_hints,omitempty"`
}

type ReverseProxySiteStatus struct {
	ID           string `json:"id"`
	Domain       string `json:"domain"`
	Status       string `json:"status"`
	Error        string `json:"error,omitempty"`
	CertNotAfter string `json:"cert_not_after,omitempty"`
}

type ReverseProxyRequest struct {
	RequestID string `json:"request_id"`
}

type ReverseProxyInstallParams struct {
	RequestID string `json:"request_id"`
	Engine    string `json:"engine"`
}

type ReverseProxyApplyParams struct {
	RequestID string             `json:"request_id"`
	Config    ReverseProxyConfig `json:"config"`
}

type ReverseProxyResultParams struct {
	RequestID      string                   `json:"request_id"`
	Kind           string                   `json:"kind"`
	Status         string                   `json:"status"`
	Error          string                   `json:"error,omitempty"`
	Engine         string                   `json:"engine,omitempty"`
	Revision       uint64                   `json:"revision,omitempty"`
	Installed      bool                     `json:"installed,omitempty"`
	SkippedInstall bool                     `json:"skipped_install,omitempty"`
	Capability     *ReverseProxyCapability  `json:"capability,omitempty"`
	SiteStatuses   []ReverseProxySiteStatus `json:"site_statuses,omitempty"`
}

func hasRPControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func ValidReverseProxyEngine(engine string) bool {
	return engine == ReverseProxyEngineCaddy || engine == ReverseProxyEngineNginx
}

func NormalizeReverseProxyDomain(raw string) (string, error) {
	if strings.ContainsAny(raw, "\"';/\\*\r\n\t") {
		return "", fmt.Errorf("域名包含非法字符")
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if d == "" || len(d) > 235 || hasRPControlOrSpace(d) {
		return "", fmt.Errorf("域名格式无效")
	}
	if strings.Contains(d, "..") || net.ParseIP(d) != nil || net.ParseIP(strings.Trim(d, "[]")) != nil {
		return "", fmt.Errorf("域名不能是 IP 地址或包含连续点号")
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("域名至少需要包含两级标签")
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("域名格式无效")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("域名仅支持小写字母、数字、点号和连字符")
			}
		}
	}
	tld := labels[len(labels)-1]
	hasAlpha := false
	for i := 0; i < len(tld); i++ {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			hasAlpha = true
			break
		}
	}
	if len(tld) < 2 || !hasAlpha {
		return "", fmt.Errorf("顶级域名无效")
	}
	return d, nil
}

func NormalizeReverseProxyUpstream(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\t\x00") {
		return "", fmt.Errorf("上游目标不能包含协议、路径或特殊字符")
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 253 || hasRPControlOrSpace(s) {
		return "", fmt.Errorf("上游目标格式无效（仅支持 host:port 或 [IPv6]:port）")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/?#;\"'*\\") {
		return "", fmt.Errorf("上游目标不能包含协议、路径或特殊字符")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("上游目标格式无效（仅支持 host:port 或 [IPv6]:port）")
	}
	if portStr == "" {
		return "", fmt.Errorf("上游端口无效")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return "", fmt.Errorf("上游端口必须是 1 到 65535 的数字")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("上游端口必须在 1 到 65535 之间")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() {
			return "", fmt.Errorf("上游主机地址无效")
		}
		if addr.Is6() {
			return "[" + addr.String() + "]:" + strconv.Itoa(port), nil
		}
		return addr.String() + ":" + strconv.Itoa(port), nil
	}
	if strings.Contains(host, ":") || strings.Contains(host, "..") {
		return "", fmt.Errorf("上游主机名无效")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("上游主机名无效")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("上游主机名包含非法字符")
			}
		}
	}
	return host + ":" + strconv.Itoa(port), nil
}

func ValidReverseProxyCertKey(key string) bool {
	if key == "" || len(key) > 235 || hasRPControlOrSpace(key) {
		return false
	}
	if strings.Contains(key, "..") || key[0] == '.' || key[len(key)-1] == '.' || key[0] == '-' || key[len(key)-1] == '-' {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func validReverseProxySiteID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func NormalizeReverseProxyConfig(cfg ReverseProxyConfig) (ReverseProxyConfig, error) {
	cfg.Engine = strings.ToLower(strings.TrimSpace(cfg.Engine))
	if cfg.Engine == "" {
		if cfg.Enabled || len(cfg.Sites) > 0 {
			return cfg, fmt.Errorf("请选择反向代理引擎（caddy 或 nginx）")
		}
	} else if !ValidReverseProxyEngine(cfg.Engine) {
		return cfg, fmt.Errorf("不支持的反向代理引擎：%s", cfg.Engine)
	}
	if cfg.Sites == nil {
		cfg.Sites = []ReverseProxySite{}
	}
	seenIDs := make(map[string]struct{}, len(cfg.Sites))
	seenDomains := make(map[string]struct{}, len(cfg.Sites))
	for i := range cfg.Sites {
		site := cfg.Sites[i]
		site.ID = strings.TrimSpace(site.ID)
		if !validReverseProxySiteID(site.ID) {
			return cfg, fmt.Errorf("站点 ID 无效")
		}
		if _, dup := seenIDs[site.ID]; dup {
			return cfg, fmt.Errorf("站点 ID 重复：%s", site.ID)
		}
		seenIDs[site.ID] = struct{}{}

		domain, err := NormalizeReverseProxyDomain(site.Domain)
		if err != nil {
			return cfg, fmt.Errorf("站点域名 %q 无效：%w", site.Domain, err)
		}
		if _, dup := seenDomains[domain]; dup {
			return cfg, fmt.Errorf("站点域名重复：%s", domain)
		}
		seenDomains[domain] = struct{}{}
		site.Domain = domain

		upstream, err := NormalizeReverseProxyUpstream(site.Upstream)
		if err != nil {
			return cfg, fmt.Errorf("站点 %s 上游无效：%w", domain, err)
		}
		site.Upstream = upstream

		if site.ListenPort == 0 {
			site.ListenPort = 443
		}
		if site.ListenPort < 1 || site.ListenPort > 65535 {
			return cfg, fmt.Errorf("站点 %s 监听端口必须在 1 到 65535 之间", domain)
		}
		if site.ListenPort != 443 {
			site.RedirectHTTP = false
		}

		site.DeployMode = strings.ToLower(strings.TrimSpace(site.DeployMode))
		if site.DeployMode == "" {
			site.DeployMode = ReverseProxyDeployDirect
		}
		if site.DeployMode != ReverseProxyDeployDirect && site.DeployMode != ReverseProxyDeployProxy {
			return cfg, fmt.Errorf("站点 %s 接入模式无效", domain)
		}

		site.CertMode = strings.ToLower(strings.TrimSpace(site.CertMode))
		if site.CertMode == "" {
			site.CertMode = ReverseProxyCertReuse
		}
		if site.CertMode != ReverseProxyCertReuse && site.CertMode != ReverseProxyCertIssue {
			return cfg, fmt.Errorf("站点 %s 证书模式无效", domain)
		}

		site.CertID = strings.TrimSpace(site.CertID)
		site.CertKey = strings.ToLower(strings.TrimSpace(site.CertKey))
		if site.CertKey != "" && !ValidReverseProxyCertKey(site.CertKey) {
			return cfg, fmt.Errorf("站点 %s 证书键无效", domain)
		}
		site.ProtectionGroupID = strings.TrimSpace(site.ProtectionGroupID)
		cfg.Sites[i] = site
	}
	return cfg, nil
}

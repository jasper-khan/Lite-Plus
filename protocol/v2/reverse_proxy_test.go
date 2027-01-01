package v2

import (
	"strings"
	"testing"
)

func TestNormalizeReverseProxyDomain(t *testing.T) {
	valid := []struct{ in, want string }{
		{"app.example.com", "app.example.com"},
		{" APP.Example.COM. ", "app.example.com"},
		{"0.xn--d1acufc.co", "0.xn--d1acufc.co"},
	}
	for _, tc := range valid {
		got, err := NormalizeReverseProxyDomain(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeReverseProxyDomain(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	invalid := []string{
		"",
		"localhost",
		"*.example.com",
		"127.0.0.1",
		"[::1]",
		"a..example.com",
		"-bad.example.com",
		"bad-.example.com",
		"bad.example.com;",
		"bad.example.com\n",
		"bad\"quote.example.com",
		"a/b.example.com",
		"bad_under.example.com",
		"example.123",
		strings.Repeat("a", 230) + ".example.com",
	}
	for _, raw := range invalid {
		if got, err := NormalizeReverseProxyDomain(raw); err == nil {
			t.Fatalf("NormalizeReverseProxyDomain(%q) = %q, want error", raw, got)
		}
	}
}

func TestNormalizeReverseProxyUpstream(t *testing.T) {
	valid := []struct{ in, want string }{
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"localhost:3000", "localhost:3000"},
		{"app_svc:65535", "app_svc:65535"},
		{"[2001:db8::1]:443", "[2001:db8::1]:443"},
		{"[::1]:8080", "[::1]:8080"},
	}
	for _, tc := range valid {
		got, err := NormalizeReverseProxyUpstream(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeReverseProxyUpstream(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	invalid := []string{
		"",
		"localhost",
		"http://127.0.0.1:8080",
		"https://127.0.0.1:443",
		"127.0.0.1:8080/api",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"127.0.0.1:+80",
		"127.0.0.1:80\n",
		"127.0.0.1:80;",
		"foo..bar:80",
		"-foo:80",
		"2001:db8::1:443",
		"[::ffff:127.0.0.1]:80",
	}
	for _, raw := range invalid {
		if got, err := NormalizeReverseProxyUpstream(raw); err == nil {
			t.Fatalf("NormalizeReverseProxyUpstream(%q) = %q, want error", raw, got)
		}
	}
}

func TestNormalizeReverseProxyConfig(t *testing.T) {
	empty, err := NormalizeReverseProxyConfig(ReverseProxyConfig{})
	if err != nil || empty.Sites == nil || empty.Engine != "" {
		t.Fatalf("empty config = (%+v, %v)", empty, err)
	}
	if _, err := NormalizeReverseProxyConfig(ReverseProxyConfig{Enabled: true}); err == nil {
		t.Fatal("enabled config without engine must fail")
	}
	cfg, err := NormalizeReverseProxyConfig(ReverseProxyConfig{
		Enabled: true,
		Engine:  "Caddy",
		Sites: []ReverseProxySite{
			{ID: "s1", Enabled: true, Domain: "A.Example.com", Upstream: "127.0.0.1:8080", ListenPort: 8443, RedirectHTTP: true},
		},
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	s := cfg.Sites[0]
	if cfg.Engine != ReverseProxyEngineCaddy || s.Domain != "a.example.com" || s.RedirectHTTP || s.DeployMode != ReverseProxyDeployDirect || s.CertMode != ReverseProxyCertReuse {
		t.Fatalf("unexpected normalized site: %+v", cfg)
	}
	if _, err := NormalizeReverseProxyConfig(ReverseProxyConfig{
		Enabled: true,
		Engine:  ReverseProxyEngineNginx,
		Sites: []ReverseProxySite{
			{ID: "s1", Domain: "a.example.com", Upstream: "127.0.0.1:8080"},
			{ID: "s2", Domain: "A.example.com", Upstream: "127.0.0.1:8081"},
		},
	}); err == nil {
		t.Fatal("duplicate domain must fail")
	}
	if _, err := NormalizeReverseProxyConfig(ReverseProxyConfig{
		Enabled: true,
		Engine:  ReverseProxyEngineNginx,
		Sites:   []ReverseProxySite{{ID: "s1", Domain: "a.example.com", Upstream: "127.0.0.1:8080", CertKey: "../bad"}},
	}); err == nil {
		t.Fatal("unsafe cert key must fail")
	}
}

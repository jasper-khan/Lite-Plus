package v2

import (
	"testing"
	"time"
)

func TestNormalizeProtectionIP(t *testing.T) {
	got, ok := NormalizeProtectionIP(" 203.0.113.8 ")
	if !ok || got != "203.0.113.8" {
		t.Fatalf("%q %v", got, ok)
	}
	if _, ok := NormalizeProtectionIP("nope"); ok {
		t.Fatal("invalid")
	}
	if ProtectionIPFamily("2001:db8::1") != "v6" {
		t.Fatal("v6")
	}
	if !ValidProtectionLogFormat(ProtectionLogSSHD) || ValidProtectionLogFormat("regex") {
		t.Fatal("log format")
	}
	if !IsProtectionJournalPath("journal:sshd") || IsProtectionJournalPath("/var/log/auth.log") {
		t.Fatal("journal path")
	}
}

func TestProtectionBanExpiryPermanent(t *testing.T) {
	if NormalizeProtectionBanSec(0) != ProtectionDefaultBanSec || NormalizeProtectionBanSec(-8) != ProtectionBanPermanentSec || NormalizeProtectionBanSec(120) != 120 {
		t.Fatal("normalize")
	}
	now := time.Date(2026, 11, 12, 8, 0, 0, 0, time.UTC)
	if !ProtectionBanNever(ProtectionBanExpiry(now, ProtectionBanPermanentSec)) {
		t.Fatal("never")
	}
	got := ProtectionBanExpiry(now, 600)
	if !got.Equal(now.Add(600 * time.Second)) {
		t.Fatalf("%s", got)
	}
}

func TestCheckProtectionSSHSources(t *testing.T) {
	sshd := ProtectionLogSource{ID: "s1", Format: ProtectionLogSSHD, Path: ProtectionJournalSSHD, BindPort: "12560"}
	ok := ProtectionConfig{
		Sources:  []ProtectionLogSource{sshd},
		Policies: []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "12560", SourceID: "s1", RequestWindowSec: 60, RequestThreshold: 3}},
	}
	if err := CheckProtectionSSHSources(ok); err != nil {
		t.Fatal(err)
	}
	dup := ok
	dup.Sources = []ProtectionLogSource{sshd, {ID: "s2", Format: ProtectionLogSSHD, Path: "/var/log/auth.log", BindPort: "12560"}}
	if err := CheckProtectionSSHSources(dup); err == nil {
		t.Fatal("duplicate sshd")
	}
	mismatch := ok
	mismatch.Policies[0].Port = "22"
	if err := CheckProtectionSSHSources(mismatch); err == nil {
		t.Fatal("linked port mismatch")
	}
	auto := ProtectionConfig{
		Sources:  []ProtectionLogSource{sshd},
		Policies: []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "22", RequestWindowSec: 60, RequestThreshold: 3}},
	}
	if err := CheckProtectionSSHSources(auto); err == nil {
		t.Fatal("auto ssh-only port mismatch")
	}
	nginx := ProtectionLogSource{ID: "n1", Format: ProtectionLogNginxCombined, Path: "/var/log/nginx/access.log", BindProtocol: "tcp", BindPort: "443"}
	mixedHTTP := ProtectionConfig{
		Sources:  []ProtectionLogSource{sshd, nginx},
		Policies: []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "443", RequestWindowSec: 60, RequestThreshold: 20}},
	}
	if err := CheckProtectionSSHSources(mixedHTTP); err != nil {
		t.Fatal(err)
	}
	mixedDead := mixedHTTP
	mixedDead.Policies = []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "22", RequestWindowSec: 60, RequestThreshold: 3}}
	if err := CheckProtectionSSHSources(mixedDead); err == nil {
		t.Fatal("auto mixed ssh mismatch")
	}
	caddy := ProtectionLogSource{ID: "c1", Format: ProtectionLogCaddyJSON, Path: "/var/log/caddy/access.log", BindProtocol: "tcp", BindPort: "443"}
	mixedJSON := ProtectionConfig{
		Sources:  []ProtectionLogSource{sshd, caddy},
		Policies: []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "443", RequestWindowSec: 60, RequestThreshold: 20}},
	}
	if err := CheckProtectionSSHSources(mixedJSON); err != nil {
		t.Fatal(err)
	}
	emptyCaddy := ProtectionLogSource{ID: "c1", Format: ProtectionLogCaddyJSON, Path: "/var/log/caddy/access.log"}
	mixedEmpty := ProtectionConfig{
		Sources:  []ProtectionLogSource{sshd, emptyCaddy},
		Policies: []ProtectionPolicy{{ID: "p1", Protocol: "tcp", Port: "22", RequestWindowSec: 60, RequestThreshold: 3}},
	}
	if err := CheckProtectionSSHSources(mixedEmpty); err == nil {
		t.Fatal("empty HTTP bind must not cover SSH mismatch")
	}
}

func TestProtectionNativeEnhancementHelpers(t *testing.T) {
	if _, ok := NormalizeProtectionIP("1.2.3.4\n"); ok {
		t.Fatal("control char must be rejected")
	}
	if got, ok := NormalizeProtectionBanTarget("2001:db8:1:2:abcd::/64"); !ok || got != "2001:db8:1:2::/64" {
		t.Fatalf("ban target /64 = %q %v", got, ok)
	}
	if _, ok := NormalizeProtectionBanTarget("2001:db8:1::/48"); ok {
		t.Fatal("non-/64 prefix must be rejected")
	}
	if _, ok := NormalizeProtectionBanTarget("192.0.2.0/24"); ok {
		t.Fatal("IPv4 CIDR ban target must be rejected")
	}
	if got, ok := ProtectionBanTargetForIP("2001:db8:1:2::99", true); !ok || got != "2001:db8:1:2::/64" {
		t.Fatalf("prefix64 = %q %v", got, ok)
	}
	if got, ok := ProtectionBanTargetForIP("::ffff:192.0.2.5", true); !ok || got != "192.0.2.5" {
		t.Fatalf("v4-mapped = %q %v", got, ok)
	}
	fam, elem, ok := ProtectionBanTargetNft("2001:db8:1:2::/64")
	if !ok || fam != "v6_64" || elem != "2001:db8:1:2::" {
		t.Fatalf("nft target = %q %q %v", fam, elem, ok)
	}
	if got, ok := NormalizeProtectionWhitelistEntry("10.0.0.5/24"); !ok || got != "10.0.0.0/24" {
		t.Fatalf("whitelist cidr = %q %v", got, ok)
	}
	if got, ok := NormalizeProtectionWhitelistEntry("192.0.2.9/32"); !ok || got != "192.0.2.9" {
		t.Fatalf("whitelist /32 collapse = %q %v", got, ok)
	}
	if _, ok := NormalizeProtectionWhitelistEntry("0.0.0.0/0"); ok {
		t.Fatal("0.0.0.0/0 must be rejected")
	}
	if _, ok := NormalizeProtectionWhitelistEntry("::/0"); ok {
		t.Fatal("::/0 must be rejected")
	}
	if _, ok := NormalizeProtectionWhitelistEntry("10.0.0.0/24\r"); ok {
		t.Fatal("control char in whitelist must be rejected")
	}
	wl := []string{"10.0.0.0/24", "2001:db8:1::/48", "198.51.100.7"}
	if !ProtectionWhitelistMatches(wl, "10.0.0.42") || ProtectionWhitelistMatches(wl, "10.0.1.42") {
		t.Fatal("v4 cidr match")
	}
	if !ProtectionWhitelistMatches(wl, "2001:db8:1:2::/64") || ProtectionWhitelistMatches(wl, "2001:db8:2:2::/64") {
		t.Fatal("v6 /64 cidr match")
	}
	if !ProtectionWhitelistMatches(wl, "198.51.100.7") {
		t.Fatal("exact ip match")
	}
	intel, err := NormalizeProtectionIntelConfig(&ProtectionIntelConfig{Enabled: true})
	if err != nil || intel.SyncIntervalHours != DefaultProtectionIntelIntervalHours {
		t.Fatalf("intel normalize = %+v %v", intel, err)
	}
	if _, err := NormalizeProtectionIntelConfig(&ProtectionIntelConfig{SourceURL: "file:///etc/passwd"}); err == nil {
		t.Fatal("non-http intel URL must fail")
	}
	if _, err := NormalizeProtectionIntelConfig(&ProtectionIntelConfig{SourceURL: "https://example.com/{commit}/list.txt"}); err == nil {
		t.Fatal("{commit} placeholder without commit_url must fail")
	}
	if _, err := NormalizeProtectionIntelConfig(&ProtectionIntelConfig{SourceURL: "https://example.com/{commit}/list.txt", CommitURL: "https://api.example.com/commits"}); err != nil {
		t.Fatalf("{commit} placeholder with commit_url must pass: %v", err)
	}
	backoff, err := NormalizeProtectionBackoffConfig(&ProtectionBackoffConfig{Enabled: true})
	if err != nil || backoff.Multiplier != 2 || backoff.MaxDurationSec != 86400 || backoff.WindowHours != 24 {
		t.Fatalf("backoff normalize = %+v %v", backoff, err)
	}
	if ComputeProtectionBackoffSec(600, 0, backoff) != 600 ||
		ComputeProtectionBackoffSec(600, 1, backoff) != 1200 ||
		ComputeProtectionBackoffSec(600, 2, backoff) != 2400 ||
		ComputeProtectionBackoffSec(600, 20, backoff) != 86400 ||
		ComputeProtectionBackoffSec(-1, 5, backoff) != -1 {
		t.Fatal("backoff progression mismatch")
	}
	if ComputeProtectionBackoffSec(100000, 2, backoff) != 100000 {
		t.Fatal("baseSec > maxSec should clamp to baseSec")
	}
}

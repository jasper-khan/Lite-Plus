package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jasper-khan/lite-plus-helper/subtpl"
)

func TestDispatchJSSenderValidateAndSend(t *testing.T) {
	// Invalid script (missing sendMessage)
	if _, err := dispatch("js_sender.validate", json.RawMessage(`{"script":"function foo() { return true; }"}`)); err == nil {
		t.Fatal("expected missing sendMessage error")
	}

	// Valid script
	if _, err := dispatch("js_sender.validate", json.RawMessage(`{"script":"function sendMessage(m, t) { return true; }"}`)); err != nil {
		t.Fatalf("unexpected validate error: %v", err)
	}

	// Async fetch + sendEvent test against local HTTP server
	var gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	script := `
		function sendMessage(msg, title) { return true; }
		async function sendEvent(ev) {
			const res = await fetch(` + "`" + srv.URL + "`" + `, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ event: ev.event, msg: ev.message })
			});
			return res.ok;
		}
	`
	reqBytes, _ := json.Marshal(map[string]any{
		"script":  script,
		"mode":    "event",
		"message": "fallback",
		"title":   "Test",
		"event_payload": map[string]any{
			"event":   "Test",
			"message": "hello-goja",
		},
	})
	if _, err := dispatch("js_sender.send", reqBytes); err != nil {
		t.Fatalf("js_sender.send failed: %v", err)
	}
	if gotBody != `{"event":"Test","msg":"hello-goja"}` {
		t.Fatalf("unexpected fetch payload: %q", gotBody)
	}
}

func TestDispatchSubtplPrepareRenderAndDetect(t *testing.T) {
	// detect_target
	detReq, _ := json.Marshal(map[string]any{
		"user_agent": "Clash.Meta/1.18",
		"fallback":   "xray",
		"auto":       true,
	})
	detRes, err := dispatch("subtpl.detect_target", detReq)
	if err != nil {
		t.Fatalf("subtpl.detect_target failed: %v", err)
	}
	sel, ok := detRes.(subtpl.Selection)
	if !ok || sel.Client != "mihomo" {
		t.Fatalf("expected mihomo selection, got %#v", detRes)
	}

	// prepare rejects proxy-providers in clash
	badPrep, _ := json.Marshal(map[string]any{
		"kind":    "clash",
		"content": "proxy-providers:\n  p1:\n    type: http\n    url: https://example.com/sub\n",
	})
	if _, err := dispatch("subtpl.prepare", badPrep); err == nil {
		t.Fatal("expected prepare to reject proxy-providers")
	}

	// prepare strips embedded proxies
	goodPrep, _ := json.Marshal(map[string]any{
		"kind":    "clash",
		"content": "proxies:\n  - name: secret\n    type: ss\nrules:\n  - MATCH,DIRECT\n",
	})
	prepRes, err := dispatch("subtpl.prepare", goodPrep)
	if err != nil {
		t.Fatalf("subtpl.prepare failed: %v", err)
	}
	prepMap := prepRes.(map[string]string)
	if strings.Contains(prepMap["content"], "secret") {
		t.Fatalf("expected proxies to be stripped, got: %s", prepMap["content"])
	}

	// render built-in templates across mihomo, sing-box, loon, surge
	nodes := []subtpl.Node{
		{
			Name:        "HK-VLESS",
			Protocol:    "vless",
			Host:        "hk.example.com",
			Port:        443,
			UUID:        "11111111-2222-3333-4444-555555555555",
			Security:    "tls",
			Type:        "ws",
			Path:        "/ws",
			SNI:         "hk.example.com",
			Fingerprint: "chrome",
		},
		{
			Name:     "JP-SS",
			Protocol: "shadowsocks",
			Host:     "jp.example.com",
			Port:     8388,
			Cipher:   "aes-256-gcm",
			Password: "supersecretpassword",
		},
	}

	for _, tc := range []struct {
		client string
		kind   string
		want   string
	}{
		{"mihomo", "clash", "HK-VLESS"},
		{"sing-box", "sing-box", "HK-VLESS"},
		{"loon", "loon", "JP-SS"},
		{"surge", "surge", "JP-SS"},
	} {
		tpl := subtpl.DefaultTemplate(tc.kind)
		renderReq, _ := json.Marshal(map[string]any{
			"client":   tc.client,
			"template": tpl,
			"nodes":    nodes,
			"extra":    []string{},
		})
		res, err := dispatch("subtpl.render", renderReq)
		if err != nil {
			t.Fatalf("subtpl.render(%s) failed: %v", tc.client, err)
		}
		doc := res.(subtpl.Document)
		if !strings.Contains(doc.Body, tc.want) {
			t.Fatalf("subtpl.render(%s) missing %q in body:\n%s", tc.client, tc.want, doc.Body)
		}
	}
}

package agentwire

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGrantsValidation(t *testing.T) {
	all := AllGrants()
	if len(all) != 8 {
		t.Fatalf("len(AllGrants()) = %d, want 8", len(all))
	}
	for _, g := range all {
		if !ValidGrant(string(g)) {
			t.Fatalf("ValidGrant(%q) = false, want true", g)
		}
	}
	for _, bad := range []string{"", "*", "admin:*", "keys:write", "config:write", "triage:confirm"} {
		if ValidGrant(bad) {
			t.Fatalf("ValidGrant(%q) = true, want false", bad)
		}
	}

	if err := ValidateGrants([]Grant{GrantIngestWrite, GrantRiskRead, GrantConfigRead, GrantTriageMark}); err != nil {
		t.Fatalf("ValidateGrants valid set failed: %v", err)
	}
	if err := ValidateGrants(nil); err == nil {
		t.Fatal("ValidateGrants(nil) succeeded, want error")
	}
	if err := ValidateGrants([]Grant{GrantRiskRead, GrantRiskRead}); err == nil {
		t.Fatal("ValidateGrants duplicate succeeded, want error")
	}
	if err := ValidateGrants([]Grant{"unknown:grant"}); err == nil {
		t.Fatal("ValidateGrants unknown succeeded, want error")
	}
	if err := ValidateGrants([]Grant{GrantTriagePropose, GrantTriageMark}); err == nil {
		t.Fatal("ValidateGrants mutually exclusive triage grants succeeded, want error")
	}
}

func TestValidAPIKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	good := APIKeyPrefix + base64.RawURLEncoding.EncodeToString(raw)
	if !ValidAPIKey(good) {
		t.Fatalf("ValidAPIKey(%q) = false, want true", good)
	}
	for _, bad := range []string{
		"",
		"pk_ing_" + base64.RawURLEncoding.EncodeToString(raw),
		APIKeyPrefix + "short",
		APIKeyPrefix + strings.Repeat("!", 43),
		good + "=",
	} {
		if ValidAPIKey(bad) {
			t.Fatalf("ValidAPIKey(%q) = true, want false", bad)
		}
	}
}

func TestDecodeStrictAndNoteRefusal(t *testing.T) {
	// Valid SuppressionMarker without free-text note decodes cleanly.
	validMarker := []byte(`{
		"marker_id": "11111111-1111-4111-8111-111111111111",
		"direction": "suppress",
		"state": "agent_active",
		"class": "mitigated",
		"reason": "config_control",
		"config_ref": "VIPS_BLOCK_UNTRUSTED=1",
		"targets": [{"advisory_keys": ["CVE-2026-0001"], "ecosystem": "pypi", "package_name": "pyvips"}],
		"source_ids": ["22222222-2222-4222-8222-222222222222"],
		"edited_on_confirm": false,
		"owner_asserted": false,
		"console_url": "https://app.patkp.com/#/proj/suppressions/11111111-1111-4111-8111-111111111111"
	}`)
	var m SuppressionMarker
	if err := DecodeStrict(validMarker, &m); err != nil {
		t.Fatalf("DecodeStrict valid SuppressionMarker failed: %v", err)
	}
	if m.MarkerID != "11111111-1111-4111-8111-111111111111" || m.Reason != "config_control" {
		t.Fatalf("unexpected decoded marker: %+v", m)
	}

	// Free-text `note` MUST be rejected on SuppressionMarker.
	markerWithNote := bytes.Replace(validMarker, []byte(`"reason": "config_control",`), []byte(`"reason": "config_control", "note": "internal hostname db-01.corp",`), 1)
	var m2 SuppressionMarker
	if err := DecodeStrict(markerWithNote, &m2); err == nil {
		t.Fatal("DecodeStrict accepted unexpected `note` field on SuppressionMarker")
	}

	// Trailing JSON token MUST be rejected.
	trailing := append(append([]byte{}, validMarker...), []byte(` {"extra":true}`)...)
	var m3 SuppressionMarker
	if err := DecodeStrict(trailing, &m3); err == nil {
		t.Fatal("DecodeStrict accepted trailing JSON token")
	}

	// Strict decoding of KeySelfResponse and unknown field refusal.
	keyJSON := []byte(`{
		"schema": "patchkeep.key_self.v1",
		"status": "ok",
		"key_prefix": "pk_api_7x9Km2",
		"scope_kind": "project",
		"target_source_id": null,
		"grants": ["risk:read", "config:read"]
	}`)
	var ks KeySelfResponse
	if err := DecodeStrict(keyJSON, &ks); err != nil {
		t.Fatalf("DecodeStrict KeySelfResponse failed: %v", err)
	}
	if !ks.HasGrant(GrantRiskRead) || !ks.HasGrant(GrantConfigRead) || ks.HasGrant(GrantIngestWrite) {
		t.Fatalf("unexpected HasGrant results for %+v", ks.Grants)
	}

	var ksBad KeySelfResponse
	if err := DecodeStrict([]byte(`{"schema":"patchkeep.key_self.v1","secret_hash":"abc"}`), &ksBad); err == nil {
		t.Fatal("DecodeStrict accepted unknown field on KeySelfResponse")
	}
}

func TestContainsPossibleSecret(t *testing.T) {
	secrets := []string{
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
		"key is pk_api_1234567890abcdef",
		"old key pk_ing_abcdef123456",
		"pk_sum_abcdef123456",
		"pk_met_abcdef123456",
		"pk_rpt_abcdef123456",
		"pk_zk_abcdef123456",
		"stripe sk_live_1234567890abcdef",
		"stripe rk_test_abcdef123456",
		"token sk_1234567890abcdefghij",
		"github ghp_1234567890abcdefghij",
		"github gho_1234567890abcdefghij",
		"gitlab glpat-abcdef1234567890",
		"slack xoxb-1234567890-abcdef",
		"aws AKIAIOSFODNN7EXAMPLE",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload",
	}
	for _, s := range secrets {
		if !ContainsPossibleSecret(s) {
			t.Errorf("ContainsPossibleSecret(%q) = false, want true", s)
		}
	}

	clean := []string{
		"",
		"VIPS_BLOCK_UNTRUSTED=1 mitigates CVE-2026-1234 on image processor",
		"https://github.com/example/repo/pull/412",
		"PR #412 upgrades starlette to 1.3.1",
		"risk:read and triage:mark enabled",
	}
	for _, s := range clean {
		if ContainsPossibleSecret(s) {
			t.Errorf("ContainsPossibleSecret(%q) = true, want false", s)
		}
	}

	req := TriageMarkerRequest{
		Note: "Mitigated via config",
		Targets: []TriageTargetInput{{
			AdvisoryID:  "CVE-2026-0001",
			Ecosystem:   "pypi",
			PackageName: "starlette",
		}},
	}
	if req.ContainsPossibleSecret() {
		t.Fatal("clean TriageMarkerRequest flagged as secret")
	}
	req.ConfigRef = "Authorization: Bearer supersecretvalue12345"
	if !req.ContainsPossibleSecret() {
		t.Fatal("TriageMarkerRequest with Bearer token not flagged as secret")
	}

	wl := ActionWorkLinkRequest{Kind: "pr", URL: "https://github.com/org/repo/pull/1", Label: "PR #1"}
	if wl.ContainsPossibleSecret() {
		t.Fatal("clean ActionWorkLinkRequest flagged as secret")
	}
	wl.Label = "ghp_1234567890abcdefghij"
	if !wl.ContainsPossibleSecret() {
		t.Fatal("ActionWorkLinkRequest with GitHub token not flagged as secret")
	}
}

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testTelemetryEnvelope() TelemetryEnvelope {
	return TelemetryEnvelope{
		SchemaVersion: telemetrySchemaVersion,
		EventID:       "evt_01JTEST",
		TimestampUTC:  "2026-12-28T09:21:00Z",
		Module:        TelemetryModuleBackup,
		CaseID:        "CASE-2026-001",
		OperatorMode:  "verified_export",
		Source: TelemetrySource{
			Kind:            "image",
			Path:            "./fixtures/evidence.dd",
			SectorSizeBytes: 512,
			OffsetBytes:     0,
			LengthBytes:     1048576,
		},
		Integrity: TelemetryIntegrity{
			Algorithm: "sha256",
			DigestHex: strings.Repeat("a", 64),
			Verified:  true,
		},
		Payload: map[string]any{"snapshot_id": "snapshot-1"},
	}
}

func TestTelemetryEmitterWritesWazuhAndSplunk(t *testing.T) {
	var splunkRequest map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Splunk hec-token" {
			t.Errorf("Authorization = %q", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&splunkRequest); err != nil {
			t.Errorf("decode Splunk request: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logPath := filepath.Join(t.TempDir(), "wazuh", "telemetry.json")
	emitter, err := NewTelemetryEmitter(TelemetryEmitterOptions{
		WazuhLogPath:   logPath,
		SplunkHECURL:   server.URL,
		SplunkHECToken: "hec-token",
		SplunkHECIndex: "link_tracker_forensics",
		HTTPClient:     server.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelemetryEmitter() error = %v", err)
	}
	if err := emitter.Emit(context.Background(), testTelemetryEnvelope()); err != nil {
		t.Fatalf("Emit() error = %v", err)
	}

	wazuhBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var wazuhEvent TelemetryEnvelope
	if err := json.Unmarshal(wazuhBytes, &wazuhEvent); err != nil {
		t.Fatalf("decode Wazuh event: %v", err)
	}
	if wazuhEvent.EventID != "evt_01JTEST" {
		t.Fatalf("Wazuh EventID = %q", wazuhEvent.EventID)
	}
	if wazuhEvent.SplunkHEC.Index != "link_tracker_forensics" {
		t.Fatalf("Wazuh SplunkHEC.Index = %q", wazuhEvent.SplunkHEC.Index)
	}
	if got := splunkRequest["index"]; got != "link_tracker_forensics" {
		t.Fatalf("Splunk index = %#v", got)
	}
	event, ok := splunkRequest["event"].(map[string]any)
	if !ok || event["event_id"] != "evt_01JTEST" {
		t.Fatalf("Splunk event = %#v", splunkRequest["event"])
	}
}

func TestTelemetryEmitterRejectsInvalidEnvelope(t *testing.T) {
	emitter, err := NewTelemetryEmitter(TelemetryEmitterOptions{
		WazuhLogPath: filepath.Join(t.TempDir(), "wazuh.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	event := testTelemetryEnvelope()
	event.Integrity.DigestHex = "not-a-digest"
	if err := emitter.Emit(context.Background(), event); err == nil {
		t.Fatal("Emit() returned nil for invalid digest")
	}
}

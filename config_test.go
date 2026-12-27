package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func validSuiteEnvironment() map[string]string {
	return map[string]string{
		"CAMERA_STREAM_URL":               "http://mockcam:8080/stream",
		"AUTHORIZED_TARGETS":              "192.0.2.0/24,camera.example",
		"SOURCE_IMAGE_PATHS":              "/mnt/source/images",
		"SOURCE_DISK_PATHS":               "/mnt/source/disks",
		"SNAPSHOT_DIR":                    "/mnt/output/snapshots",
		"SNAPSHOT_INTERVAL_SEC":           "5",
		"DASHBOARD_ADDR":                  ":8081",
		"CARVED_ARTIFACT_DIR":             "/mnt/output/carved",
		"SQLITE_OUTPUT_DIR":               "/mnt/output/sqlite",
		"ARCHIVE_OUTPUT_DIR":              "/mnt/output/archive",
		"AES_256_GCM_KEY_BASE64":          base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))),
		"API_AUTH_TOKEN":                  "api-token",
		"DASHBOARD_AUTH_TOKEN":            "dashboard-token",
		"SPLUNK_HEC_URL":                  "https://splunk.example:8088/services/collector/event",
		"SPLUNK_HEC_TOKEN":                "hec-token",
		"SPLUNK_HEC_INDEX":                "camera_events",
		"SPLUNK_HEC_INSECURE_SKIP_VERIFY": "true",
	}
}

func loadFromMap(values map[string]string) (SuiteConfig, error) {
	return loadSuiteConfig(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
}

func TestLoadSuiteConfig(t *testing.T) {
	values := validSuiteEnvironment()
	for key, value := range values {
		t.Setenv(key, value)
	}

	config, err := LoadSuiteConfig()
	if err != nil {
		t.Fatalf("loadSuiteConfig() error = %v", err)
	}
	if config.CameraStreamURL != "http://mockcam:8080/stream" {
		t.Fatalf("CameraStreamURL = %q", config.CameraStreamURL)
	}
	if config.SnapshotIntervalSec != 5 {
		t.Fatalf("SnapshotIntervalSec = %d, want 5", config.SnapshotIntervalSec)
	}
	if config.DashboardAddr != ":8081" {
		t.Fatalf("DashboardAddr = %q", config.DashboardAddr)
	}
	if len(config.AES256GCMKey) != 32 {
		t.Fatalf("AES256GCMKey length = %d, want 32", len(config.AES256GCMKey))
	}
	if !config.SplunkHECInsecureSkipVerify {
		t.Fatal("SplunkHECInsecureSkipVerify = false, want true")
	}
}

func TestLoadSuiteConfigRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string)
		want   string
	}{
		{
			name: "invalid camera URL",
			mutate: func(values map[string]string) {
				values["CAMERA_STREAM_URL"] = "file:///tmp/feed"
			},
			want: "CAMERA_STREAM_URL",
		},
		{
			name: "invalid target",
			mutate: func(values map[string]string) {
				values["AUTHORIZED_TARGETS"] = "bad_target"
			},
			want: "AUTHORIZED_TARGETS",
		},
		{
			name: "invalid snapshot interval",
			mutate: func(values map[string]string) {
				values["SNAPSHOT_INTERVAL_SEC"] = "0"
			},
			want: "SNAPSHOT_INTERVAL_SEC",
		},
		{
			name: "invalid dashboard address",
			mutate: func(values map[string]string) {
				values["DASHBOARD_ADDR"] = "8081"
			},
			want: "DASHBOARD_ADDR",
		},
		{
			name: "invalid key",
			mutate: func(values map[string]string) {
				values["AES_256_GCM_KEY_BASE64"] = "not-base64"
			},
			want: "AES_256_GCM_KEY_BASE64",
		},
		{
			name: "invalid TLS setting",
			mutate: func(values map[string]string) {
				values["SPLUNK_HEC_INSECURE_SKIP_VERIFY"] = "sometimes"
			},
			want: "SPLUNK_HEC_INSECURE_SKIP_VERIFY",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values := validSuiteEnvironment()
			test.mutate(values)
			_, err := loadFromMap(values)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("loadSuiteConfig() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestLoadSuiteConfigRequiresAtLeastOneSource(t *testing.T) {
	values := validSuiteEnvironment()
	delete(values, "SOURCE_IMAGE_PATHS")
	delete(values, "SOURCE_DISK_PATHS")

	_, err := loadFromMap(values)
	if err == nil || !strings.Contains(err.Error(), "SOURCE_IMAGE_PATHS") {
		t.Fatalf("loadSuiteConfig() error = %v, want source path error", err)
	}
}

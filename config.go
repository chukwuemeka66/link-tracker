package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type SuiteConfig struct {
	CameraStreamURL             string
	AuthorizedTargets           []string
	SourceImagePaths            []string
	SourceDiskPaths             []string
	SnapshotDir                 string
	SnapshotIntervalSec         int
	DashboardAddr               string
	CarvedArtifactDir           string
	SQLiteOutputDir             string
	ArchiveOutputDir            string
	AES256GCMKey                []byte
	APIAuthToken                string
	DashboardAuthToken          string
	SplunkHECURL                string
	SplunkHECToken              string
	SplunkHECIndex              string
	SplunkHECInsecureSkipVerify bool
}

type envLookup func(string) (string, bool)

func LoadSuiteConfig() (SuiteConfig, error) {
	return loadSuiteConfig(os.LookupEnv)
}

func loadSuiteConfig(lookup envLookup) (SuiteConfig, error) {
	cameraStreamURL, err := requiredEnv(lookup, "CAMERA_STREAM_URL")
	if err != nil {
		return SuiteConfig{}, err
	}
	if err := validateCameraURL(cameraStreamURL); err != nil {
		return SuiteConfig{}, fmt.Errorf("CAMERA_STREAM_URL: %w", err)
	}

	authorizedTargets, err := parseCSV(lookup, "AUTHORIZED_TARGETS", true)
	if err != nil {
		return SuiteConfig{}, err
	}
	for _, target := range authorizedTargets {
		if err := validateAuthorizedTarget(target); err != nil {
			return SuiteConfig{}, fmt.Errorf("AUTHORIZED_TARGETS: %w", err)
		}
	}

	sourceImagePaths, err := parseCSV(lookup, "SOURCE_IMAGE_PATHS", false)
	if err != nil {
		return SuiteConfig{}, err
	}
	sourceDiskPaths, err := parseCSV(lookup, "SOURCE_DISK_PATHS", false)
	if err != nil {
		return SuiteConfig{}, err
	}
	if len(sourceImagePaths) == 0 && len(sourceDiskPaths) == 0 {
		return SuiteConfig{}, fmt.Errorf("SOURCE_IMAGE_PATHS or SOURCE_DISK_PATHS is required")
	}
	for _, path := range append(sourceImagePaths, sourceDiskPaths...) {
		if err := validatePath(path); err != nil {
			return SuiteConfig{}, fmt.Errorf("source path %q: %w", path, err)
		}
	}

	snapshotDir, err := requiredEnv(lookup, "SNAPSHOT_DIR")
	if err != nil {
		return SuiteConfig{}, err
	}
	snapshotIntervalRaw, err := requiredEnv(lookup, "SNAPSHOT_INTERVAL_SEC")
	if err != nil {
		return SuiteConfig{}, err
	}
	snapshotIntervalSec, err := strconv.ParseInt(snapshotIntervalRaw, 10, 32)
	if err != nil || snapshotIntervalSec <= 0 {
		return SuiteConfig{}, fmt.Errorf("SNAPSHOT_INTERVAL_SEC must be a positive integer")
	}
	dashboardAddr, err := requiredEnv(lookup, "DASHBOARD_ADDR")
	if err != nil {
		return SuiteConfig{}, err
	}
	if err := validateDashboardAddr(dashboardAddr); err != nil {
		return SuiteConfig{}, fmt.Errorf("DASHBOARD_ADDR: %w", err)
	}
	carvedArtifactDir, err := requiredEnv(lookup, "CARVED_ARTIFACT_DIR")
	if err != nil {
		return SuiteConfig{}, err
	}
	sqliteOutputDir, err := requiredEnv(lookup, "SQLITE_OUTPUT_DIR")
	if err != nil {
		return SuiteConfig{}, err
	}
	archiveOutputDir, err := requiredEnv(lookup, "ARCHIVE_OUTPUT_DIR")
	if err != nil {
		return SuiteConfig{}, err
	}
	for key, path := range map[string]string{
		"SNAPSHOT_DIR":        snapshotDir,
		"CARVED_ARTIFACT_DIR": carvedArtifactDir,
		"SQLITE_OUTPUT_DIR":   sqliteOutputDir,
		"ARCHIVE_OUTPUT_DIR":  archiveOutputDir,
	} {
		if err := validatePath(path); err != nil {
			return SuiteConfig{}, fmt.Errorf("%s: %w", key, err)
		}
	}

	keyBase64, err := requiredEnv(lookup, "AES_256_GCM_KEY_BASE64")
	if err != nil {
		return SuiteConfig{}, err
	}
	key, err := base64.StdEncoding.DecodeString(keyBase64)
	if err != nil || len(key) != 32 {
		return SuiteConfig{}, fmt.Errorf("AES_256_GCM_KEY_BASE64 must be a base64-encoded 32-byte key")
	}

	apiAuthToken, err := requiredEnv(lookup, "API_AUTH_TOKEN")
	if err != nil {
		return SuiteConfig{}, err
	}
	dashboardAuthToken, err := requiredEnv(lookup, "DASHBOARD_AUTH_TOKEN")
	if err != nil {
		return SuiteConfig{}, err
	}

	splunkHECURL, err := requiredEnv(lookup, "SPLUNK_HEC_URL")
	if err != nil {
		return SuiteConfig{}, err
	}
	if err := validateSplunkHECURL(splunkHECURL); err != nil {
		return SuiteConfig{}, fmt.Errorf("SPLUNK_HEC_URL: %w", err)
	}
	splunkHECToken, err := requiredEnv(lookup, "SPLUNK_HEC_TOKEN")
	if err != nil {
		return SuiteConfig{}, err
	}
	splunkHECIndex, err := requiredEnv(lookup, "SPLUNK_HEC_INDEX")
	if err != nil {
		return SuiteConfig{}, err
	}
	splunkHECInsecureSkipVerifyRaw, err := requiredEnv(lookup, "SPLUNK_HEC_INSECURE_SKIP_VERIFY")
	if err != nil {
		return SuiteConfig{}, err
	}
	splunkHECInsecureSkipVerify, err := strconv.ParseBool(splunkHECInsecureSkipVerifyRaw)
	if err != nil {
		return SuiteConfig{}, fmt.Errorf("SPLUNK_HEC_INSECURE_SKIP_VERIFY must be true or false")
	}

	return SuiteConfig{
		CameraStreamURL:             cameraStreamURL,
		AuthorizedTargets:           authorizedTargets,
		SourceImagePaths:            sourceImagePaths,
		SourceDiskPaths:             sourceDiskPaths,
		SnapshotDir:                 snapshotDir,
		SnapshotIntervalSec:         int(snapshotIntervalSec),
		DashboardAddr:               dashboardAddr,
		CarvedArtifactDir:           carvedArtifactDir,
		SQLiteOutputDir:             sqliteOutputDir,
		ArchiveOutputDir:            archiveOutputDir,
		AES256GCMKey:                key,
		APIAuthToken:                apiAuthToken,
		DashboardAuthToken:          dashboardAuthToken,
		SplunkHECURL:                splunkHECURL,
		SplunkHECToken:              splunkHECToken,
		SplunkHECIndex:              splunkHECIndex,
		SplunkHECInsecureSkipVerify: splunkHECInsecureSkipVerify,
	}, nil
}

func requiredEnv(lookup envLookup, key string) (string, error) {
	value, ok := lookup(key)
	if !ok || strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	return strings.TrimSpace(value), nil
}

func parseCSV(lookup envLookup, key string, required bool) ([]string, error) {
	raw, ok := lookup(key)
	if !ok || strings.TrimSpace(raw) == "" {
		if required {
			return nil, fmt.Errorf("%s is required", key)
		}
		return nil, nil
	}

	values := make([]string, 0)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, fmt.Errorf("%s contains an empty value", key)
		}
		values = append(values, item)
	}
	return values, nil
}

func validateCameraURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid camera URL %q", rawURL)
	}
	switch parsed.Scheme {
	case "rtsp", "http", "https":
		return nil
	default:
		return fmt.Errorf("camera URL %q must use rtsp, http, or https", rawURL)
	}
}

func validateSplunkHECURL(rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid HEC URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("HEC URL must use http or https")
	}
	return nil
}

func validateDashboardAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid dashboard address")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return fmt.Errorf("dashboard port must be between 1 and 65535")
	}
	return nil
}

func validateAuthorizedTarget(target string) error {
	if strings.Contains(target, "/") {
		if _, _, err := net.ParseCIDR(target); err != nil {
			return fmt.Errorf("invalid CIDR target %q", target)
		}
		return nil
	}
	if net.ParseIP(target) != nil {
		return nil
	}
	if !validHostname(target) {
		return fmt.Errorf("invalid host target %q", target)
	}
	return nil
}

func validHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') &&
				(char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validatePath(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || filepath.Clean(path) == "." {
		return fmt.Errorf("invalid path")
	}
	return nil
}

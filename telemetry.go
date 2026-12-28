package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const telemetrySchemaVersion = "1.0.0"

type TelemetryModule string

const (
	TelemetryModuleRecovery  TelemetryModule = "recovery"
	TelemetryModuleCarver    TelemetryModule = "carver"
	TelemetryModuleForensics TelemetryModule = "forensics"
	TelemetryModulePartition TelemetryModule = "partition"
	TelemetryModuleBackup    TelemetryModule = "backup"
)

type TelemetrySource struct {
	Kind            string `json:"kind"`
	Path            string `json:"path"`
	SectorSizeBytes int64  `json:"sector_size_bytes"`
	OffsetBytes     int64  `json:"offset_bytes"`
	LengthBytes     int64  `json:"length_bytes"`
}

type TelemetryIntegrity struct {
	Algorithm string `json:"algorithm"`
	DigestHex string `json:"digest_hex"`
	Verified  bool   `json:"verified"`
}

type TelemetryCrypto struct {
	Cipher     string `json:"cipher,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	NonceB64   string `json:"nonce_b64,omitempty"`
	AADContext string `json:"aad_context,omitempty"`
}

type TelemetrySplunkHEC struct {
	Index      string `json:"index"`
	Source     string `json:"source"`
	Sourcetype string `json:"sourcetype"`
}

type TelemetryEnvelope struct {
	SchemaVersion string             `json:"schema_version"`
	EventID       string             `json:"event_id"`
	TimestampUTC  string             `json:"timestamp_utc"`
	Module        TelemetryModule    `json:"module"`
	CaseID        string             `json:"case_id"`
	OperatorMode  string             `json:"operator_mode"`
	Source        TelemetrySource    `json:"source"`
	Integrity     TelemetryIntegrity `json:"integrity"`
	Crypto        TelemetryCrypto    `json:"crypto"`
	SplunkHEC     TelemetrySplunkHEC `json:"splunk_hec"`
	Payload       map[string]any     `json:"payload"`
}

type TelemetryEmitter interface {
	Emit(context.Context, TelemetryEnvelope) error
}

type TelemetryEmitterOptions struct {
	WazuhLogPath                string
	SplunkHECURL                string
	SplunkHECToken              string
	SplunkHECIndex              string
	SplunkHECInsecureSkipVerify bool
	HTTPClient                  *http.Client
}

type multiTelemetryEmitter struct {
	emitters    []TelemetryEmitter
	splunkIndex string
}

type wazuhTelemetryEmitter struct {
	logPath string
}

type splunkHECEmitter struct {
	endpoint string
	token    string
	index    string
	client   *http.Client
}

func NewTelemetryEmitter(options TelemetryEmitterOptions) (TelemetryEmitter, error) {
	if options.WazuhLogPath == "" && options.SplunkHECURL == "" {
		return nil, fmt.Errorf("telemetry emitter requires Wazuh log path or Splunk HEC URL")
	}

	emitters := make([]TelemetryEmitter, 0, 2)
	if options.WazuhLogPath != "" {
		emitters = append(emitters, &wazuhTelemetryEmitter{logPath: options.WazuhLogPath})
	}
	if options.SplunkHECURL != "" {
		emitter, err := newSplunkHECEmitter(options)
		if err != nil {
			return nil, err
		}
		emitters = append(emitters, emitter)
	}
	return &multiTelemetryEmitter{
		emitters:    emitters,
		splunkIndex: options.SplunkHECIndex,
	}, nil
}

func newSplunkHECEmitter(options TelemetryEmitterOptions) (*splunkHECEmitter, error) {
	if options.SplunkHECToken == "" {
		return nil, fmt.Errorf("Splunk HEC token is required")
	}
	if options.SplunkHECIndex == "" {
		return nil, fmt.Errorf("Splunk HEC index is required")
	}
	parsed, err := url.Parse(options.SplunkHECURL)
	if err != nil || parsed.Host == "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("invalid Splunk HEC URL")
	}

	client := options.HTTPClient
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if options.SplunkHECInsecureSkipVerify {
			transport.TLSClientConfig = &tls.Config{
				InsecureSkipVerify: true,
			}
		}
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		}
	}
	return &splunkHECEmitter{
		endpoint: options.SplunkHECURL,
		token:    options.SplunkHECToken,
		index:    options.SplunkHECIndex,
		client:   client,
	}, nil
}

func (emitter *multiTelemetryEmitter) Emit(ctx context.Context, event TelemetryEnvelope) error {
	normalized, err := normalizeTelemetryEnvelope(event)
	if err != nil {
		return err
	}
	if normalized.SplunkHEC.Index == "" {
		normalized.SplunkHEC.Index = emitter.splunkIndex
	}
	if normalized.SplunkHEC.Source == "" {
		normalized.SplunkHEC.Source = "link-tracker"
	}
	if normalized.SplunkHEC.Sourcetype == "" {
		normalized.SplunkHEC.Sourcetype = "_json"
	}

	var emitErrors []error
	for _, child := range emitter.emitters {
		if err := child.Emit(ctx, normalized); err != nil {
			emitErrors = append(emitErrors, err)
		}
	}
	return errors.Join(emitErrors...)
}

func (emitter *wazuhTelemetryEmitter) Emit(ctx context.Context, event TelemetryEnvelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := emitWazuhTelemetryEvent(emitter.logPath, event); err != nil {
		return fmt.Errorf("emit Wazuh telemetry event: %w", err)
	}
	return nil
}

func (emitter *splunkHECEmitter) Emit(ctx context.Context, event TelemetryEnvelope) error {
	if event.SplunkHEC.Index == "" {
		event.SplunkHEC.Index = emitter.index
	}
	if event.SplunkHEC.Source == "" {
		event.SplunkHEC.Source = "link-tracker"
	}
	if event.SplunkHEC.Sourcetype == "" {
		event.SplunkHEC.Sourcetype = "_json"
	}
	timestamp, err := time.Parse(time.RFC3339Nano, event.TimestampUTC)
	if err != nil {
		return fmt.Errorf("parse telemetry timestamp: %w", err)
	}
	requestBody := struct {
		Time       int64             `json:"time"`
		Index      string            `json:"index"`
		Source     string            `json:"source"`
		Sourcetype string            `json:"sourcetype"`
		Event      TelemetryEnvelope `json:"event"`
	}{
		Time:       timestamp.Unix(),
		Index:      event.SplunkHEC.Index,
		Source:     event.SplunkHEC.Source,
		Sourcetype: event.SplunkHEC.Sourcetype,
		Event:      event,
	}
	body, err := json.Marshal(requestBody)
	if err != nil {
		return fmt.Errorf("encode Splunk HEC request: %w", err)
	}
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		emitter.endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create Splunk HEC request: %w", err)
	}
	request.Header.Set("Authorization", "Splunk "+emitter.token)
	request.Header.Set("Content-Type", "application/json")

	response, err := emitter.client.Do(request)
	if err != nil {
		return fmt.Errorf("send Splunk HEC request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		responseBody, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
		if readErr != nil {
			return fmt.Errorf("read Splunk HEC response: %w", readErr)
		}
		return fmt.Errorf(
			"Splunk HEC returned %s: %s",
			response.Status,
			strings.TrimSpace(string(responseBody)),
		)
	}
	return nil
}

func normalizeTelemetryEnvelope(event TelemetryEnvelope) (TelemetryEnvelope, error) {
	if event.SchemaVersion == "" {
		event.SchemaVersion = telemetrySchemaVersion
	}
	if event.SchemaVersion != telemetrySchemaVersion {
		return TelemetryEnvelope{}, fmt.Errorf(
			"unsupported telemetry schema version %q",
			event.SchemaVersion,
		)
	}
	if event.EventID == "" {
		return TelemetryEnvelope{}, fmt.Errorf("telemetry event_id is required")
	}
	if event.TimestampUTC == "" {
		return TelemetryEnvelope{}, fmt.Errorf("telemetry timestamp_utc is required")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, event.TimestampUTC)
	_, offset := timestamp.Zone()
	if err != nil || offset != 0 {
		return TelemetryEnvelope{}, fmt.Errorf(
			"telemetry timestamp_utc must be an RFC3339 UTC timestamp",
		)
	}
	if !validTelemetryModule(event.Module) {
		return TelemetryEnvelope{}, fmt.Errorf("invalid telemetry module %q", event.Module)
	}
	if event.CaseID == "" {
		return TelemetryEnvelope{}, fmt.Errorf("telemetry case_id is required")
	}
	if !validOperatorMode(event.OperatorMode) {
		return TelemetryEnvelope{}, fmt.Errorf(
			"invalid telemetry operator_mode %q",
			event.OperatorMode,
		)
	}
	if !validTelemetrySourceKind(event.Source.Kind) {
		return TelemetryEnvelope{}, fmt.Errorf(
			"invalid telemetry source kind %q",
			event.Source.Kind,
		)
	}
	if event.Source.Path == "" {
		return TelemetryEnvelope{}, fmt.Errorf("telemetry source.path is required")
	}
	if event.Integrity.Algorithm != "sha256" {
		return TelemetryEnvelope{}, fmt.Errorf(
			"telemetry integrity algorithm must be sha256",
		)
	}
	digest, err := hex.DecodeString(event.Integrity.DigestHex)
	if err != nil || len(digest) != 32 {
		return TelemetryEnvelope{}, fmt.Errorf(
			"telemetry integrity digest_hex must contain 32 bytes",
		)
	}
	if event.Crypto.Cipher != "" {
		if event.Crypto.Cipher != "AES-256-GCM" {
			return TelemetryEnvelope{}, fmt.Errorf("unsupported telemetry cipher")
		}
		if event.Crypto.KeyID == "" {
			return TelemetryEnvelope{}, fmt.Errorf("telemetry crypto.key_id is required")
		}
		nonce, err := base64.StdEncoding.DecodeString(event.Crypto.NonceB64)
		if err != nil || len(nonce) != 12 {
			return TelemetryEnvelope{}, fmt.Errorf(
				"telemetry crypto.nonce_b64 must encode 12 bytes",
			)
		}
	}
	if event.Payload == nil {
		event.Payload = map[string]any{}
	}
	return event, nil
}

func validTelemetryModule(module TelemetryModule) bool {
	switch module {
	case TelemetryModuleRecovery,
		TelemetryModuleCarver,
		TelemetryModuleForensics,
		TelemetryModulePartition,
		TelemetryModuleBackup:
		return true
	default:
		return false
	}
}

func validOperatorMode(mode string) bool {
	switch mode {
	case "read_only", "dry_run", "verified_export":
		return true
	default:
		return false
	}
}

func validTelemetrySourceKind(kind string) bool {
	switch kind {
	case "image", "disk", "sqlite", "stream":
		return true
	default:
		return false
	}
}

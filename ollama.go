package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

type OllamaTriage struct {
	RiskLevel           string   `json:"risk_level"`
	LikelyCauses        []string `json:"likely_causes"`
	NextForensicChecks  []string `json:"next_forensic_checks"`
	RequiresHumanReview bool     `json:"requires_human_review"`
}

type ollamaTriageInput struct {
	ManifestSHA256          string   `json:"manifest_sha256"`
	ChecksumFileSHA256      string   `json:"checksum_file_sha256"`
	Format                  string   `json:"format"`
	JournalMode             string   `json:"journal_mode"`
	WALPresent              bool     `json:"wal_present"`
	SHMPresent              bool     `json:"shm_present"`
	WALToDBRatio            float64  `json:"wal_to_db_ratio"`
	FileCount               int      `json:"file_count"`
	MissingOptionalSidecars []string `json:"missing_optional_sidecars"`
	Errors                  []string `json:"errors"`
	WazuhCorrelationIDs     []string `json:"wazuh_correlation_ids"`
	ML                      struct {
		AnomalyScore float64 `json:"anomaly_score"`
		IsAnomalous  bool    `json:"is_anomalous"`
	} `json:"ml"`
}

type ollamaChatRequest struct {
	Model    string         `json:"model"`
	Stream   bool           `json:"stream"`
	Format   map[string]any `json:"format"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

type ollamaChatResponse struct {
	Message struct {
		Content string `json:"content"`
	} `json:"message"`
}

func triageAcquisitionWithOllama(
	endpoint, model string,
	timeout time.Duration,
	manifest AcquisitionManifest,
) (OllamaTriage, error) {
	if model == "" {
		return OllamaTriage{}, fmt.Errorf("Ollama model is required")
	}
	requestURL, err := parseLoopbackOllamaEndpoint(endpoint)
	if err != nil {
		return OllamaTriage{}, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	input := ollamaTriageInput{
		ManifestSHA256:          manifest.ManifestSHA256,
		ChecksumFileSHA256:      manifest.ChecksumFileSHA256,
		Format:                  manifest.Format,
		JournalMode:             manifest.JournalMode,
		WALPresent:              manifest.WALPresent,
		SHMPresent:              manifest.SHMPresent,
		WALToDBRatio:            manifest.WALToDBRatio,
		FileCount:               len(manifest.Files),
		MissingOptionalSidecars: manifest.MissingOptionalSidecars,
		Errors:                  manifest.Errors,
		WazuhCorrelationIDs:     []string{manifest.ManifestSHA256},
	}
	input.ML.AnomalyScore = manifest.AnomalyScore
	input.ML.IsAnomalous = manifest.QuarantineRecommended
	payload, err := json.Marshal(input)
	if err != nil {
		return OllamaTriage{}, fmt.Errorf("encode Ollama triage input: %w", err)
	}

	request := ollamaChatRequest{
		Model:  model,
		Stream: false,
		Format: ollamaTriageSchema(),
	}
	request.Messages = append(request.Messages, struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}{
		Role:    "system",
		Content: "Return only the required JSON triage object. Never decide hash validity.",
	})
	request.Messages = append(request.Messages, struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}{
		Role:    "user",
		Content: string(payload),
	})
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return OllamaTriage{}, fmt.Errorf("encode Ollama request: %w", err)
	}

	httpRequest, err := http.NewRequest(http.MethodPost, requestURL, bytes.NewReader(requestBytes))
	if err != nil {
		return OllamaTriage{}, fmt.Errorf("create Ollama request: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(httpRequest)
	if err != nil {
		return OllamaTriage{}, fmt.Errorf("call Ollama: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return OllamaTriage{}, fmt.Errorf("Ollama returned HTTP status %d", response.StatusCode)
	}

	var chatResponse ollamaChatResponse
	if err := json.NewDecoder(response.Body).Decode(&chatResponse); err != nil {
		return OllamaTriage{}, fmt.Errorf("decode Ollama response: %w", err)
	}
	var triage OllamaTriage
	if err := json.Unmarshal([]byte(chatResponse.Message.Content), &triage); err != nil {
		return OllamaTriage{}, fmt.Errorf("decode Ollama triage JSON: %w", err)
	}
	if err := validateOllamaTriage(&triage, manifest); err != nil {
		return OllamaTriage{}, err
	}
	return triage, nil
}

func parseLoopbackOllamaEndpoint(endpoint string) (string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("parse Ollama endpoint: %w", err)
	}
	if parsed.Scheme != "http" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("Ollama endpoint must be an HTTP loopback URL")
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("Ollama endpoint must use localhost or a loopback IP")
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/api/chat"
	} else if parsed.Path != "/api/chat" {
		return "", fmt.Errorf("Ollama endpoint path must be /api/chat")
	}
	return parsed.String(), nil
}

func ollamaTriageSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"risk_level": map[string]any{
				"type": "string",
				"enum": []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"},
			},
			"likely_causes": map[string]any{
				"type":     "array",
				"items":    map[string]any{"type": "string"},
				"minItems": 1,
			},
			"next_forensic_checks": map[string]any{
				"type":     "array",
				"items":    map[string]any{"type": "string"},
				"minItems": 1,
			},
			"requires_human_review": map[string]any{"type": "boolean"},
		},
		"required": []string{
			"risk_level",
			"likely_causes",
			"next_forensic_checks",
			"requires_human_review",
		},
		"additionalProperties": false,
	}
}

func validateOllamaTriage(triage *OllamaTriage, manifest AcquisitionManifest) error {
	switch triage.RiskLevel {
	case "LOW", "MEDIUM", "HIGH", "CRITICAL":
	default:
		return fmt.Errorf("Ollama triage has invalid risk_level")
	}
	if len(triage.LikelyCauses) == 0 {
		return fmt.Errorf("Ollama triage has no likely_causes")
	}
	if len(triage.NextForensicChecks) == 0 {
		return fmt.Errorf("Ollama triage has no next_forensic_checks")
	}
	if manifest.QuarantineRecommended || len(manifest.Errors) > 0 {
		triage.RequiresHumanReview = true
	}
	return nil
}

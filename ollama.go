package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type OllamaTriage struct {
	ArtifactClass         string   `json:"artifact_class"`
	RecommendedCarvers    []string `json:"recommended_carvers"`
	Confidence            float64  `json:"confidence"`
	QuarantineRecommended bool     `json:"quarantine_recommended"`
	Rationale             string   `json:"rationale"`
	SchemaVersion         string   `json:"schema_version"`
	PromptSHA256          string   `json:"prompt_sha256"`
	ModelSHA256           string   `json:"model_sha256"`
	RedactionFlags        []string `json:"redaction_flags"`
}

type ollamaTriageInput struct {
	SchemaVersion           string   `json:"schema_version"`
	ManifestSHA256          string   `json:"manifest_sha256"`
	ChecksumFileSHA256      string   `json:"checksum_file_sha256"`
	Format                  string   `json:"format"`
	JournalMode             string   `json:"journal_mode"`
	WALPresent              bool     `json:"wal_present"`
	SHMPresent              bool     `json:"shm_present"`
	WALToDBRatio            float64  `json:"wal_to_db_ratio"`
	FileCount               int      `json:"file_count"`
	MissingOptionalSidecars []string `json:"missing_optional_sidecars"`
	SQLite                  struct {
		SchemaNames          []string `json:"schema_names"`
		TableNames           []string `json:"table_names"`
		FreelistPageCount    int64    `json:"freelist_page_count"`
		UnallocatedPageCount int64    `json:"unallocated_page_count"`
		OverflowPagesParsed  int64    `json:"overflow_pages_parsed"`
	} `json:"sqlite"`
	Carving struct {
		MIMEHitHistogram        map[string]int64 `json:"mime_hit_histogram"`
		WALFramesRecovered      int64            `json:"wal_frames_recovered"`
		RecoveredWALFrameRanges []WALFrameRange  `json:"recovered_wal_frame_ranges"`
	} `json:"carving"`
	Anomaly struct {
		Score                 float64            `json:"score"`
		QuarantineRecommended bool               `json:"quarantine_recommended"`
		TopZScores            map[string]float64 `json:"top_z_scores"`
	} `json:"anomaly"`
	ErrorCodes          []string `json:"error_codes"`
	WazuhCorrelationIDs []string `json:"wazuh_correlation_ids"`
	RedactionFlags      []string `json:"redaction_flags"`
}

type ollamaTriageResponse struct {
	ArtifactClass         string   `json:"artifact_class"`
	RecommendedCarvers    []string `json:"recommended_carvers"`
	Confidence            float64  `json:"confidence"`
	QuarantineRecommended bool     `json:"quarantine_recommended"`
	Rationale             string   `json:"rationale"`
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
		SchemaVersion:           "1.0",
		ManifestSHA256:          manifest.ManifestSHA256,
		ChecksumFileSHA256:      manifest.ChecksumFileSHA256,
		Format:                  manifest.Format,
		JournalMode:             manifest.JournalMode,
		WALPresent:              manifest.WALPresent,
		SHMPresent:              manifest.SHMPresent,
		WALToDBRatio:            manifest.WALToDBRatio,
		FileCount:               len(manifest.Files),
		MissingOptionalSidecars: manifest.MissingOptionalSidecars,
		ErrorCodes:              ollamaErrorCodes(manifest.Errors),
		WazuhCorrelationIDs:     []string{manifest.ManifestSHA256},
		RedactionFlags:          manifest.RedactionFlags,
	}
	input.SQLite.SchemaNames = manifest.CarvingRecovery.SchemaNames
	input.SQLite.TableNames = manifest.CarvingRecovery.TableNames
	input.SQLite.FreelistPageCount = manifest.CarvingRecovery.FreelistPageCount
	input.SQLite.UnallocatedPageCount = manifest.CarvingRecovery.UnallocatedPageCount
	input.SQLite.OverflowPagesParsed = manifest.CarvingRecovery.OverflowPagesParsed
	input.Carving.MIMEHitHistogram = manifest.CarvingRecovery.CarveHitsByMIME
	input.Carving.WALFramesRecovered = manifest.CarvingRecovery.WALFramesRecovered
	input.Carving.RecoveredWALFrameRanges = manifest.CarvingRecovery.RecoveredWALFrameRanges
	input.Anomaly.Score = manifest.AnomalyScore
	input.Anomaly.QuarantineRecommended = manifest.QuarantineRecommended
	input.Anomaly.TopZScores = manifest.TopAnomalyZScores
	payload, err := json.Marshal(input)
	if err != nil {
		return OllamaTriage{}, fmt.Errorf("encode Ollama triage input: %w", err)
	}

	request := ollamaChatRequest{
		Model:  model,
		Stream: false,
		Format: ollamaTriageSchema(),
	}
	systemPrompt := "Return only the required JSON triage object. Use only the supplied redacted features. Never decide hash validity or invent names."
	request.Messages = append(request.Messages, struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}{
		Role:    "system",
		Content: systemPrompt,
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
	var modelResponse ollamaTriageResponse
	decoder := json.NewDecoder(strings.NewReader(chatResponse.Message.Content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&modelResponse); err != nil {
		return OllamaTriage{}, fmt.Errorf("decode Ollama triage JSON: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return OllamaTriage{}, fmt.Errorf("decode Ollama triage JSON: trailing data")
	}
	triage := OllamaTriage{
		ArtifactClass:         modelResponse.ArtifactClass,
		RecommendedCarvers:    modelResponse.RecommendedCarvers,
		Confidence:            modelResponse.Confidence,
		QuarantineRecommended: modelResponse.QuarantineRecommended,
		Rationale:             modelResponse.Rationale,
	}
	if err := validateOllamaTriage(&triage, manifest); err != nil {
		return OllamaTriage{}, err
	}
	triage.SchemaVersion = "1.0"
	triage.PromptSHA256 = sha256String(systemPrompt + string(payload))
	triage.ModelSHA256 = sha256String(model)
	triage.RedactionFlags = manifest.RedactionFlags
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
			"artifact_class": map[string]any{
				"type":      "string",
				"minLength": 1,
			},
			"recommended_carvers": map[string]any{
				"type":     "array",
				"items":    map[string]any{"type": "string", "minLength": 1},
				"minItems": 1,
			},
			"quarantine_recommended": map[string]any{"type": "boolean"},
			"confidence": map[string]any{
				"type":    "number",
				"minimum": 0,
				"maximum": 1,
			},
			"rationale": map[string]any{
				"type":      "string",
				"minLength": 1,
			},
		},
		"required": []string{
			"artifact_class",
			"recommended_carvers",
			"confidence",
			"quarantine_recommended",
			"rationale",
		},
		"additionalProperties": false,
	}
}

func validateOllamaTriage(triage *OllamaTriage, manifest AcquisitionManifest) error {
	if triage.ArtifactClass == "" {
		return fmt.Errorf("Ollama triage has no artifact_class")
	}
	if len(triage.RecommendedCarvers) == 0 {
		return fmt.Errorf("Ollama triage has no recommended_carvers")
	}
	for _, carver := range triage.RecommendedCarvers {
		if carver == "" {
			return fmt.Errorf("Ollama triage has an empty recommended_carver")
		}
	}
	if triage.Confidence < 0 || triage.Confidence > 1 {
		return fmt.Errorf("Ollama triage has invalid confidence")
	}
	if triage.Rationale == "" {
		return fmt.Errorf("Ollama triage has no rationale")
	}
	if manifest.QuarantineRecommended || len(manifest.Errors) > 0 {
		triage.QuarantineRecommended = true
	}
	return nil
}

func topAnomalyZScores(values map[string]float64, limit int) map[string]float64 {
	if len(values) == 0 || limit <= 0 {
		return map[string]float64{}
	}

	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		left := values[names[i]]
		right := values[names[j]]
		if abs(left) == abs(right) {
			return names[i] < names[j]
		}
		return abs(left) > abs(right)
	})
	if len(names) > limit {
		names = names[:limit]
	}

	top := make(map[string]float64, len(names))
	for _, name := range names {
		top[name] = values[name]
	}
	return top
}

func ollamaErrorCodes(errors []string) []string {
	codes := make([]string, 0, len(errors))
	seen := make(map[string]bool, len(errors))
	for _, err := range errors {
		lower := strings.ToLower(err)
		code := "acquisition_error"
		switch {
		case strings.Contains(lower, "signature"):
			code = "signature_error"
		case strings.Contains(lower, "checksum"):
			code = "checksum_error"
		case strings.Contains(lower, "permission"):
			code = "permission_error"
		case strings.Contains(lower, "database"):
			code = "database_error"
		}
		if !seen[code] {
			seen[code] = true
			codes = append(codes, code)
		}
	}
	return codes
}

func abs(value float64) float64 {
	if value < 0 {
		return -value
	}
	return value
}

func sha256String(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type wazuhAcquisitionEvent struct {
	Timestamp          string               `json:"timestamp"`
	SchemaVersion      string               `json:"schema_version"`
	Integration        string               `json:"integration"`
	EventType          string               `json:"event_type"`
	RuleID             string               `json:"rule_id,omitempty"`
	Decoder            string               `json:"decoder,omitempty"`
	ManifestSHA256     string               `json:"manifest_sha256"`
	ChecksumFileSHA256 string               `json:"checksum_file_sha256"`
	ManifestSignature  string               `json:"manifest_signature,omitempty"`
	SignerKeyID        string               `json:"signer_key_id,omitempty"`
	Format             string               `json:"format"`
	JournalMode        string               `json:"journal_mode"`
	WALPresent         bool                 `json:"wal_present"`
	SHMPresent         bool                 `json:"shm_present"`
	WALToDBRatio       float64              `json:"wal_to_db_ratio"`
	AgentID            string               `json:"agent_id,omitempty"`
	DeviceSerialHash   string               `json:"device_serial_hash,omitempty"`
	MountNamespace     string               `json:"mount_namespace,omitempty"`
	HostOS             string               `json:"host_os"`
	PublishMode        string               `json:"publish_mode"`
	OperatorUID        string               `json:"operator_uid,omitempty"`
	RedactionFlags     []string             `json:"redaction_flags"`
	FileCount          int                  `json:"file_count"`
	HashMismatches     int                  `json:"hash_mismatches"`
	MissingSidecars    []string             `json:"missing_sidecars"`
	Errors             []string             `json:"errors"`
	ML                 wazuhML              `json:"ml"`
	Success            bool                 `json:"success"`
	Error              string               `json:"error,omitempty"`
	OllamaTriage       *OllamaTriage        `json:"ollama_triage,omitempty"`
	Acquisition        *AcquisitionManifest `json:"acquisition,omitempty"`
}

type wazuhML struct {
	AnomalyScore float64 `json:"anomaly_score"`
	IsAnomalous  bool    `json:"is_anomalous"`
}

func emitWazuhAcquisitionEvent(
	logPath, _, _ string,
	manifest AcquisitionManifest,
	err error,
) error {
	event := wazuhAcquisitionEvent{
		Timestamp:          time.Now().UTC().Format(time.RFC3339Nano),
		SchemaVersion:      "1.0",
		Integration:        "archive_go",
		EventType:          "sqlite_acquisition_completed",
		RuleID:             manifest.WazuhRuleID,
		Decoder:            manifest.WazuhDecoder,
		ManifestSHA256:     manifest.ManifestSHA256,
		ChecksumFileSHA256: manifest.ChecksumFileSHA256,
		ManifestSignature:  manifest.ManifestSignature,
		SignerKeyID:        manifest.SignerKeyID,
		Format:             manifest.Format,
		JournalMode:        manifest.JournalMode,
		WALPresent:         manifest.WALPresent,
		SHMPresent:         manifest.SHMPresent,
		WALToDBRatio:       manifest.WALToDBRatio,
		AgentID:            manifest.AgentID,
		DeviceSerialHash:   manifest.DeviceSerialHash,
		MountNamespace:     manifest.MountNamespace,
		HostOS:             manifest.HostOS,
		PublishMode:        manifest.PublishMode,
		OperatorUID:        manifest.OperatorUID,
		RedactionFlags:     manifest.RedactionFlags,
		FileCount:          len(manifest.Files),
		MissingSidecars:    manifest.MissingOptionalSidecars,
		Errors:             manifest.Errors,
		Success:            err == nil,
		OllamaTriage:       manifest.OllamaTriage,
	}
	event.ML.AnomalyScore = manifest.AnomalyScore
	event.ML.IsAnomalous = manifest.QuarantineRecommended
	for _, file := range manifest.Files {
		if file.HashMatchBool != nil && !*file.HashMatchBool {
			event.HashMismatches++
		}
	}
	if err != nil {
		event.Error = err.Error()
		event.Errors = append(event.Errors, err.Error())
	} else {
		event.Acquisition = &manifest
	}

	line, marshalErr := json.Marshal(event)
	if marshalErr != nil {
		return fmt.Errorf("encode Wazuh acquisition event: %w", marshalErr)
	}
	line = append(line, '\n')

	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		return fmt.Errorf("create Wazuh log directory: %w", err)
	}
	file, openErr := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if openErr != nil {
		return fmt.Errorf("open Wazuh log: %w", openErr)
	}
	if _, writeErr := file.Write(line); writeErr != nil {
		_ = file.Close()
		return fmt.Errorf("write Wazuh log: %w", writeErr)
	}
	if syncErr := file.Sync(); syncErr != nil {
		_ = file.Close()
		return fmt.Errorf("sync Wazuh log: %w", syncErr)
	}
	if closeErr := file.Close(); closeErr != nil {
		return fmt.Errorf("close Wazuh log: %w", closeErr)
	}
	return nil
}

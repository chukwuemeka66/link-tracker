package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArchiveAndroidSQLiteCopiesDatabaseAndSidecars(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	contents := map[string]string{
		databasePath:          "database",
		databasePath + "-wal": "write-ahead-log",
		databasePath + "-shm": "shared-memory",
	}
	for path, content := range contents {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	destination := filepath.Join(root, "acquisition")
	manifest, err := ArchiveAndroidSQLiteWithOptions(databasePath, destination, ArchiveOptions{
		StrictVerify: true,
		AgentID:      "test-agent",
		SourceProvenance: SourceProvenance{
			Platform:                        "Android",
			AccountOrPackageID:              "com.example.messages",
			AcquisitionMethod:               "ADB",
			TimezoneOffset:                  "+01:00",
			CaseID:                          "CASE-001",
			WarrantOrAuthorizationReference: "AUTH-001",
		},
		StorageCryptoContext: StorageCryptoContext{
			PartitionFilesystemMap: []PartitionFilesystemEntry{{
				Partition: "userdata", Filesystem: "ext4", Offset: 4096, Length: 8192,
			}},
			FBEKeyEscrow: KeyEscrowStatus{
				Status: "lawfully-held", LawfullyHeld: true, EvidenceReference: "escrow-001",
			},
			BadBlockSectorMaps: []BadBlockSectorMap{{
				Name: "surface", StartSector: 10, EndSector: 12, Reason: "read failure",
			}},
			RawImageOffsets: []RawImageOffset{{
				Name: "userdata", Offset: 4096, Length: 8192,
			}},
		},
		CarvingRecovery: CarvingRecoveryContext{
			FreelistPageCount:       2,
			UnallocatedPageCount:    3,
			RecoveredWALFrameRanges: []WALFrameRange{{StartFrame: 4, EndFrame: 7}},
			RollbackJournalStatus:   "TRUNCATE",
			CarvedMIMEMagicHits: []CarvedMIMEMagicHit{{
				Offset: 512, Length: 64, MIMEType: "application/x-sqlite3", Magic: "SQLite format 3",
			}},
		},
		RedactionFlags: []string{"PII", "TOKEN"},
		WazuhRuleID:    "sqlite-acquisition",
		WazuhDecoder:   "archive_go",
	})
	if err != nil {
		t.Fatalf("ArchiveAndroidSQLite() error = %v", err)
	}

	if manifest.Format != "android-sqlite" || len(manifest.Files) != 3 {
		t.Fatalf("manifest = %+v, want Android SQLite with three files", manifest)
	}
	if !manifest.WALPresent || !manifest.SHMPresent {
		t.Fatalf("sidecar state = %+v", manifest)
	}
	if manifest.WALSize != int64(len(contents[databasePath+"-wal"])) ||
		manifest.SHMSize != int64(len(contents[databasePath+"-shm"])) {
		t.Fatalf("sidecar sizes = WAL %d, SHM %d", manifest.WALSize, manifest.SHMSize)
	}
	if manifest.AgentID != "test-agent" || manifest.StagingDir == "" {
		t.Fatalf("run metadata = %+v", manifest)
	}
	if manifest.SchemaVersion != "1.0" ||
		manifest.SourceProvenance.Platform != "Android" ||
		manifest.StorageCryptoContext.FBEKeyEscrow.Status != "lawfully-held" ||
		manifest.CarvingRecovery.FreelistPageCount != 2 ||
		len(manifest.RedactionFlags) != 2 ||
		manifest.WazuhRuleID != "sqlite-acquisition" ||
		manifest.WazuhDecoder != "archive_go" {
		t.Fatalf("forensic contract metadata = %+v", manifest)
	}
	if manifest.ManifestSHA256 == "" {
		t.Fatal("manifest SHA-256 is empty")
	}
	if manifest.ModelVersion != anomalyModelVersion ||
		manifest.AnomalyScore < 0 || manifest.AnomalyScore > 1 {
		t.Fatalf("manifest anomaly metadata = %+v", manifest)
	}
	for _, file := range manifest.Files {
		archivedPath := filepath.Join(destination, file.Name)
		got, err := os.ReadFile(archivedPath)
		if err != nil {
			t.Fatalf("read archived %s: %v", file.Name, err)
		}
		if string(got) != contents[filepath.Join(root, file.Name)] {
			t.Errorf("%s contents = %q", file.Name, got)
		}
		hash, err := hashFile(archivedPath)
		if err != nil {
			t.Fatalf("hash archived %s: %v", file.Name, err)
		}
		if file.SHA256 != hash {
			t.Errorf("%s hash = %q, want %q", file.Name, file.SHA256, hash)
		}
		if file.StreamSHA256 != hash || file.VerifySHA256 != hash ||
			file.HashMatchBool == nil || !*file.HashMatchBool {
			t.Errorf("%s verification fields = %+v", file.Name, file)
		}
		if file.ModelVersion != anomalyModelVersion ||
			file.AnomalyScore < 0 || file.AnomalyScore > 1 {
			t.Errorf("%s anomaly metadata = %+v", file.Name, file)
		}
	}

	manifestBytes, err := os.ReadFile(filepath.Join(destination, "acquisition.json"))
	if err != nil {
		t.Fatalf("read acquisition.json: %v", err)
	}
	var decoded AcquisitionManifest
	if err := json.Unmarshal(manifestBytes, &decoded); err != nil {
		t.Fatalf("decode acquisition.json: %v", err)
	}
	if decoded.Format != "android-sqlite" || len(decoded.Files) != 3 {
		t.Errorf("decoded manifest = %+v", decoded)
	}
	checksum, err := os.ReadFile(filepath.Join(destination, "acquisition.json.sha256"))
	if err != nil {
		t.Fatalf("read acquisition.json.sha256: %v", err)
	}
	if string(checksum) != manifest.ManifestSHA256+"\n" {
		t.Errorf("manifest checksum = %q, want %q", checksum, manifest.ManifestSHA256)
	}
}

func TestAnomalyRegistryDetectsNovelOperator(t *testing.T) {
	registry := &anomalyRegistry{
		baselines:  make(map[anomalyBaselineKey]map[string]*anomalyFeatureBaseline),
		categories: make(map[anomalyBaselineKey]map[operatorHostKey]uint64),
	}
	key := anomalyBaselineKey{
		AgentID:        "novel-agent",
		HostOS:         "test-os",
		MountNamespace: "test-mount",
		Scope:          "manifest",
	}
	known := operatorHostKey{
		OperatorUID:      "known",
		DeviceSerialHash: "known-device",
		MountNamespace:   "test-mount",
	}
	novel := operatorHostKey{
		OperatorUID:      "novel",
		DeviceSerialHash: "novel-device",
		MountNamespace:   "test-mount",
	}
	features := anomalyFeatureVector{
		WALToDBRatioZ:   0.1,
		OperatorNovelty: 1,
	}
	for i := 0; i < 2; i++ {
		if _, quarantine := registry.score(key, features, known); quarantine {
			t.Fatalf("known operator was quarantined on observation %d", i+1)
		}
	}
	score, quarantine := registry.score(key, features, novel)
	if score != 1 || !quarantine {
		t.Fatalf("novel operator score = %v, quarantine = %v; want 1, true", score, quarantine)
	}
}

func TestArchiveAndroidSQLiteEmitsWazuhSuccessAndErrorEvents(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(databasePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write database: %v", err)
	}
	logPath := filepath.Join(root, "wazuh", "acquisitions.json")
	destination := filepath.Join(root, "acquisition")
	if _, err := ArchiveAndroidSQLiteWithOptions(databasePath, destination, ArchiveOptions{
		AgentID:        "wazuh-agent",
		WazuhLogPath:   logPath,
		RedactionFlags: []string{"PII"},
		WazuhRuleID:    "sqlite-acquisition",
		WazuhDecoder:   "archive_go",
	}); err != nil {
		t.Fatalf("ArchiveAndroidSQLiteWithOptions() error = %v", err)
	}
	if _, err := ArchiveAndroidSQLiteWithOptions("", filepath.Join(root, "invalid"), ArchiveOptions{
		WazuhLogPath: logPath,
	}); err == nil {
		t.Fatal("ArchiveAndroidSQLiteWithOptions() succeeded for missing database")
	}

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read Wazuh log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Wazuh event count = %d, want 2; log = %q", len(lines), logBytes)
	}
	var successEvent wazuhAcquisitionEvent
	if err := json.Unmarshal([]byte(lines[0]), &successEvent); err != nil {
		t.Fatalf("decode success event: %v", err)
	}
	if !successEvent.Success || successEvent.Acquisition == nil ||
		successEvent.EventType != "sqlite_acquisition_completed" ||
		successEvent.Integration != "archive_go" ||
		successEvent.ManifestSHA256 == "" ||
		successEvent.ChecksumFileSHA256 != successEvent.ManifestSHA256 ||
		successEvent.SchemaVersion != "1.0" ||
		successEvent.RuleID != "sqlite-acquisition" ||
		successEvent.Decoder != "archive_go" ||
		len(successEvent.RedactionFlags) != 1 ||
		successEvent.ML.AnomalyScore != successEvent.Acquisition.AnomalyScore ||
		successEvent.ML.IsAnomalous != successEvent.Acquisition.QuarantineRecommended {
		t.Fatalf("success event = %+v", successEvent)
	}
	var errorEvent wazuhAcquisitionEvent
	if err := json.Unmarshal([]byte(lines[1]), &errorEvent); err != nil {
		t.Fatalf("decode error event: %v", err)
	}
	if errorEvent.Success || errorEvent.Error == "" ||
		errorEvent.EventType != "sqlite_acquisition_completed" {
		t.Fatalf("error event = %+v", errorEvent)
	}
}

func TestTriageAcquisitionWithOllama(t *testing.T) {
	var request ollamaChatRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Errorf("Ollama request path = %q, want /api/chat", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode Ollama request: %v", err)
		}
		response := ollamaChatResponse{}
		response.Message.Content = `{
			"risk_level":"LOW",
			"likely_causes":["active WAL checkpoint"],
			"next_forensic_checks":["check SQLite PRAGMA wal_checkpoint"],
			"requires_human_review":false,
			"confidence":0.9,
			"rationale":"WAL state is consistent with an active checkpoint"
		}`
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode Ollama response: %v", err)
		}
	}))
	defer server.Close()

	manifest := AcquisitionManifest{
		Format:                "android-sqlite",
		ManifestSHA256:        "manifest",
		ChecksumFileSHA256:    "manifest",
		AnomalyScore:          0.2,
		QuarantineRecommended: true,
		RedactionFlags:        []string{"PII", "TOKEN"},
	}
	triage, err := triageAcquisitionWithOllama(
		server.URL, "test-model", 5*time.Second, manifest,
	)
	if err != nil {
		t.Fatalf("triageAcquisitionWithOllama() error = %v", err)
	}
	if triage.RiskLevel != "LOW" || !triage.RequiresHumanReview {
		t.Fatalf("triage = %+v", triage)
	}
	if triage.SchemaVersion != "1.0" || triage.PromptSHA256 == "" ||
		triage.ModelSHA256 == "" || triage.Confidence != 0.9 ||
		triage.Rationale == "" {
		t.Fatalf("triage contract = %+v", triage)
	}
	if request.Model != "test-model" || request.Stream ||
		request.Format["type"] != "object" || len(request.Messages) != 2 {
		t.Fatalf("Ollama request = %+v", request)
	}
	var input ollamaTriageInput
	if err := json.Unmarshal([]byte(request.Messages[1].Content), &input); err != nil {
		t.Fatalf("decode Ollama input: %v", err)
	}
	if input.SchemaVersion != "1.0" || len(input.RedactionFlags) != 2 {
		t.Fatalf("Ollama input contract = %+v", input)
	}
}

func TestArchiveAndroidSQLiteAttachesOllamaTriage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := ollamaChatResponse{}
		response.Message.Content = `{
			"risk_level":"MEDIUM",
			"likely_causes":["permission denial"],
			"next_forensic_checks":["check auditd"],
			"requires_human_review":false,
			"confidence":0.8,
			"rationale":"The acquisition was denied by a permission boundary"
		}`
		if err := json.NewEncoder(w).Encode(response); err != nil {
			t.Errorf("encode Ollama response: %v", err)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(databasePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write database: %v", err)
	}
	manifest, err := ArchiveAndroidSQLiteWithOptions(
		databasePath,
		filepath.Join(root, "acquisition"),
		ArchiveOptions{
			OllamaEndpoint: server.URL,
			OllamaModel:    "test-model",
		},
	)
	if err != nil {
		t.Fatalf("ArchiveAndroidSQLiteWithOptions() error = %v", err)
	}
	if manifest.OllamaTriage == nil ||
		manifest.OllamaTriage.RiskLevel != "MEDIUM" {
		t.Fatalf("Ollama triage = %+v", manifest.OllamaTriage)
	}
}

func TestParseLoopbackOllamaEndpointRejectsExternalHost(t *testing.T) {
	if _, err := parseLoopbackOllamaEndpoint("http://example.com:11434"); err == nil {
		t.Fatal("parseLoopbackOllamaEndpoint() accepted external host")
	}
}

func TestArchiveAndroidSQLiteAllowsMissingSidecars(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(databasePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write database: %v", err)
	}

	destination := filepath.Join(root, "acquisition")
	manifest, err := ArchiveAndroidSQLite(databasePath, destination)
	if err != nil {
		t.Fatalf("ArchiveAndroidSQLite() error = %v", err)
	}
	if len(manifest.Files) != 1 || manifest.Files[0].Kind != "database" {
		t.Fatalf("manifest files = %+v, want database only", manifest.Files)
	}
	if len(manifest.MissingOptionalSidecars) != 2 ||
		manifest.MissingOptionalSidecars[0] != "wal" ||
		manifest.MissingOptionalSidecars[1] != "shm" {
		t.Fatalf("missing sidecars = %+v", manifest.MissingOptionalSidecars)
	}
}

func TestArchiveAndroidSQLiteRejectsExistingDestination(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(databasePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write database: %v", err)
	}
	destination := filepath.Join(root, "acquisition")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatalf("create destination: %v", err)
	}
	marker := filepath.Join(destination, "existing.txt")
	if err := os.WriteFile(marker, []byte("untouched"), 0600); err != nil {
		t.Fatalf("write destination marker: %v", err)
	}

	if _, err := ArchiveAndroidSQLite(databasePath, destination); err == nil {
		t.Fatal("ArchiveAndroidSQLite() succeeded for existing destination")
	}
	got, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read destination marker: %v", err)
	}
	if string(got) != "untouched" {
		t.Fatalf("destination marker = %q, want untouched", got)
	}
}

func TestArchiveAndroidSQLiteRejectsReRunAgainstPublishedTarget(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(databasePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write database: %v", err)
	}
	destination := filepath.Join(root, "acquisition")
	if _, err := ArchiveAndroidSQLite(databasePath, destination); err != nil {
		t.Fatalf("first ArchiveAndroidSQLite() error = %v", err)
	}
	if _, err := ArchiveAndroidSQLite(databasePath, destination); err == nil {
		t.Fatal("second ArchiveAndroidSQLite() succeeded for published target")
	}
}

func TestCopyAcquisitionFileDetectsSourceMutation(t *testing.T) {
	root := t.TempDir()
	sourcePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(sourcePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	destinationDir := filepath.Join(root, "archive")
	if err := os.Mkdir(destinationDir, 0700); err != nil {
		t.Fatalf("create destination: %v", err)
	}

	mutatedAt := time.Now().Add(time.Hour)
	beforeCopy := func() error {
		return os.Chtimes(sourcePath, mutatedAt, mutatedAt)
	}
	if _, err := copyAcquisitionFileWithOptions(
		sourcePath, destinationDir, "database", false, beforeCopy, nil,
	); err == nil {
		t.Fatal("copyAcquisitionFileWithOptions() succeeded after source mutation")
	}
	if _, err := os.Stat(filepath.Join(destinationDir, filepath.Base(sourcePath))); !os.IsNotExist(err) {
		t.Fatalf("partial destination exists after mutation: %v", err)
	}
}

func TestCopyAcquisitionFileStrictVerifyRollsBackMismatch(t *testing.T) {
	root := t.TempDir()
	sourcePath := filepath.Join(root, "messages.db")
	if err := os.WriteFile(sourcePath, []byte("database"), 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	destinationDir := filepath.Join(root, "archive")
	if err := os.Mkdir(destinationDir, 0700); err != nil {
		t.Fatalf("create destination: %v", err)
	}

	afterCopy := func(destinationPath string) error {
		if err := os.Chmod(destinationPath, 0600); err != nil {
			return err
		}
		return os.WriteFile(destinationPath, []byte("tampered"), 0600)
	}
	if _, err := copyAcquisitionFileWithOptions(
		sourcePath, destinationDir, "database", true, nil, afterCopy,
	); err == nil {
		t.Fatal("copyAcquisitionFileWithOptions() succeeded with hash mismatch")
	}
	if _, err := os.Stat(filepath.Join(destinationDir, filepath.Base(sourcePath))); !os.IsNotExist(err) {
		t.Fatalf("mismatched destination exists after rollback: %v", err)
	}
}

func TestSQLiteJournalMode(t *testing.T) {
	root := t.TempDir()
	databasePath := filepath.Join(root, "messages.db")
	header := append([]byte("SQLite format 3\x00"), make([]byte, 4)...)
	header[18] = 2
	if err := os.WriteFile(databasePath, header, 0600); err != nil {
		t.Fatalf("write SQLite header: %v", err)
	}
	if got := sqliteJournalMode(databasePath); got != "wal" {
		t.Fatalf("sqliteJournalMode() = %q, want wal", got)
	}
}

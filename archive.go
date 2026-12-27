package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type AcquisitionFile struct {
	Kind                  string  `json:"kind"`
	Name                  string  `json:"name"`
	Size                  int64   `json:"size"`
	SHA256                string  `json:"sha256"`
	PreSize               int64   `json:"pre_size"`
	PostSize              int64   `json:"post_size"`
	PreMtimeNS            int64   `json:"pre_mtime_ns"`
	PostMtimeNS           int64   `json:"post_mtime_ns"`
	CopyDurationMS        int64   `json:"copy_duration_ms"`
	BytesPerSec           float64 `json:"bytes_per_sec"`
	StreamSHA256          string  `json:"stream_sha256"`
	VerifySHA256          string  `json:"verify_sha256,omitempty"`
	HashMatchBool         *bool   `json:"hash_match_bool,omitempty"`
	AnomalyScore          float64 `json:"anomaly_score"`
	ModelVersion          string  `json:"model_version"`
	QuarantineRecommended bool    `json:"quarantine_recommended"`
}

type SourceProvenance struct {
	Platform                        string `json:"platform"`
	AccountOrPackageID              string `json:"account_or_package_id,omitempty"`
	AcquisitionMethod               string `json:"acquisition_method"`
	TimezoneOffset                  string `json:"timezone_offset,omitempty"`
	CaseID                          string `json:"case_id,omitempty"`
	WarrantOrAuthorizationReference string `json:"warrant_or_authorization_reference,omitempty"`
}

type KeyEscrowStatus struct {
	Status            string `json:"status"`
	LawfullyHeld      bool   `json:"lawfully_held"`
	EvidenceReference string `json:"evidence_reference,omitempty"`
}

type PartitionFilesystemEntry struct {
	Partition  string `json:"partition"`
	Filesystem string `json:"filesystem"`
	Offset     int64  `json:"offset,omitempty"`
	Length     int64  `json:"length,omitempty"`
	MountPoint string `json:"mount_point,omitempty"`
}

type BadBlockSectorMap struct {
	Name        string `json:"name"`
	StartSector int64  `json:"start_sector"`
	EndSector   int64  `json:"end_sector"`
	Reason      string `json:"reason,omitempty"`
}

type RawImageOffset struct {
	Name   string `json:"name"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length,omitempty"`
}

type StorageCryptoContext struct {
	PartitionFilesystemMap []PartitionFilesystemEntry `json:"partition_filesystem_map"`
	FSType                 string                     `json:"fs_type,omitempty"`
	FBEKeyEscrow           KeyEscrowStatus            `json:"fbe_key_escrow"`
	BitLockerKeyEscrow     KeyEscrowStatus            `json:"bitlocker_key_escrow"`
	LUKSKeyEscrow          KeyEscrowStatus            `json:"luks_key_escrow"`
	BadBlockSectorMaps     []BadBlockSectorMap        `json:"bad_block_sector_maps"`
	RawImageOffsets        []RawImageOffset           `json:"raw_image_offsets"`
}

type WALFrameRange struct {
	StartFrame int64 `json:"start_frame"`
	EndFrame   int64 `json:"end_frame"`
}

type CarvedMIMEMagicHit struct {
	Offset       int64  `json:"offset"`
	Length       int64  `json:"length"`
	MIMEType     string `json:"mime_type"`
	Magic        string `json:"magic"`
	SHA256       string `json:"sha256,omitempty"`
	ArtifactPath string `json:"artifact_path,omitempty"`
}

type CarvingRecoveryContext struct {
	FreelistPageCount        int64                `json:"freelist_page_count"`
	UnallocatedPageCount     int64                `json:"unallocated_page_count"`
	RecoveredWALFrameRanges  []WALFrameRange      `json:"recovered_wal_frame_ranges"`
	RollbackJournalStatus    string               `json:"rollback_journal_status"`
	CarvedMIMEMagicHits      []CarvedMIMEMagicHit `json:"carved_mime_magic_hits"`
	BytesScanned             int64                `json:"bytes_scanned"`
	RangesScanned            int64                `json:"ranges_scanned"`
	WorkerCount              int                  `json:"worker_count"`
	IOWaitMS                 int64                `json:"io_wait_ms"`
	DurationMS               int64                `json:"duration_ms"`
	BytesPerSec              float64              `json:"bytes_per_sec"`
	BadBlocksSkipped         int64                `json:"bad_blocks_skipped"`
	WALFramesRecovered       int64                `json:"wal_frames_recovered"`
	FreelistPagesParsed      int64                `json:"freelist_pages_parsed"`
	OverflowPagesParsed      int64                `json:"overflow_pages_parsed"`
	UnallocatedRangesScanned int64                `json:"unallocated_ranges_scanned"`
	CarveHitsByMIME          map[string]int64     `json:"carve_hits_by_mime"`
	SchemaNames              []string             `json:"schema_names,omitempty"`
	TableNames               []string             `json:"table_names,omitempty"`
}

type AcquisitionManifest struct {
	Format                  string                 `json:"format"`
	SchemaVersion           string                 `json:"schema_version"`
	AcquiredAt              time.Time              `json:"acquired_at"`
	Source                  string                 `json:"source"`
	SourceProvenance        SourceProvenance       `json:"source_provenance"`
	StorageCryptoContext    StorageCryptoContext   `json:"storage_crypto_context"`
	CarvingRecovery         CarvingRecoveryContext `json:"carving_recovery"`
	Files                   []AcquisitionFile      `json:"files"`
	WALPresent              bool                   `json:"wal_present"`
	SHMPresent              bool                   `json:"shm_present"`
	WALSize                 int64                  `json:"wal_size"`
	SHMSize                 int64                  `json:"shm_size"`
	WALSizeDelta            int64                  `json:"wal_size_delta"`
	WALToDBRatio            float64                `json:"wal_to_db_ratio"`
	JournalMode             string                 `json:"journal_mode"`
	MissingOptionalSidecars []string               `json:"missing_optional_sidecars"`
	AgentID                 string                 `json:"agent_id,omitempty"`
	DeviceSerialHash        string                 `json:"device_serial_hash,omitempty"`
	MountNamespace          string                 `json:"mount_namespace,omitempty"`
	HostOS                  string                 `json:"host_os"`
	StagingDir              string                 `json:"staging_dir"`
	StagingFSType           string                 `json:"staging_fs_type,omitempty"`
	PublishMode             string                 `json:"publish_mode"`
	OperatorUID             string                 `json:"operator_uid,omitempty"`
	RedactionFlags          []string               `json:"redaction_flags"`
	WazuhRuleID             string                 `json:"wazuh_rule_id,omitempty"`
	WazuhDecoder            string                 `json:"wazuh_decoder,omitempty"`
	Errors                  []string               `json:"errors"`
	ManifestSHA256          string                 `json:"-"`
	ChecksumFileSHA256      string                 `json:"-"`
	ManifestSignature       string                 `json:"manifest_signature,omitempty"`
	SignerKeyID             string                 `json:"signer_key_id,omitempty"`
	AnomalyScore            float64                `json:"anomaly_score"`
	ModelVersion            string                 `json:"model_version"`
	QuarantineRecommended   bool                   `json:"quarantine_recommended"`
	OllamaTriage            *OllamaTriage          `json:"ollama_triage,omitempty"`
	TopAnomalyZScores       map[string]float64     `json:"-"`
}

type ArchiveOptions struct {
	StrictVerify         bool
	AgentID              string
	DeviceSerialHash     string
	MountNamespace       string
	StagingFSType        string
	OperatorUID          string
	WazuhLogPath         string
	OllamaEndpoint       string
	OllamaModel          string
	OllamaTimeout        time.Duration
	SourceProvenance     SourceProvenance
	StorageCryptoContext StorageCryptoContext
	CarvingRecovery      CarvingRecoveryContext
	RedactionFlags       []string
	WazuhRuleID          string
	WazuhDecoder         string
	SignerPrivateKey     ed25519.PrivateKey
	SignerKeyID          string
}

// ArchiveAndroidSQLite copies a database and its optional WAL/SHM sidecars into
// a new directory, hashes every copied file, and writes acquisition.json.
func ArchiveAndroidSQLite(databasePath, destinationDir string) (AcquisitionManifest, error) {
	return ArchiveAndroidSQLiteWithOptions(databasePath, destinationDir, ArchiveOptions{})
}

func ArchiveAndroidSQLiteWithOptions(databasePath, destinationDir string, options ArchiveOptions) (result AcquisitionManifest, err error) {
	wazuhLogPath := options.WazuhLogPath
	if wazuhLogPath == "" {
		wazuhLogPath = os.Getenv("WAZUH_LOG_PATH")
	}
	ollamaEndpoint := options.OllamaEndpoint
	if ollamaEndpoint == "" {
		ollamaEndpoint = os.Getenv("OLLAMA_ENDPOINT")
	}
	ollamaModel := options.OllamaModel
	if ollamaModel == "" {
		ollamaModel = os.Getenv("OLLAMA_MODEL")
	}
	ollamaTimeout := options.OllamaTimeout
	if ollamaTimeout <= 0 {
		if rawTimeout := os.Getenv("OLLAMA_TIMEOUT"); rawTimeout != "" {
			if parsed, parseErr := time.ParseDuration(rawTimeout); parseErr == nil && parsed > 0 {
				ollamaTimeout = parsed
			}
		}
	}
	defer func() {
		if result.ManifestSHA256 == "" || result.ChecksumFileSHA256 == "" {
			return
		}
		if ollamaEndpoint != "" && err == nil {
			triage, triageErr := triageAcquisitionWithOllama(
				ollamaEndpoint,
				ollamaModel,
				ollamaTimeout,
				result,
			)
			if triageErr != nil {
				err = errors.Join(err, triageErr)
			} else {
				result.OllamaTriage = &triage
			}
		}
		if wazuhLogPath == "" {
			return
		}
		if telemetryErr := emitWazuhAcquisitionEvent(
			wazuhLogPath, databasePath, destinationDir, result, err,
		); telemetryErr != nil {
			if err != nil {
				err = errors.Join(err, telemetryErr)
			} else {
				err = telemetryErr
			}
		}
	}()

	if databasePath == "" {
		return AcquisitionManifest{}, fmt.Errorf("database path is required")
	}
	if destinationDir == "" {
		return AcquisitionManifest{}, fmt.Errorf("destination directory is required")
	}

	databasePath, err = filepath.Abs(databasePath)
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("resolve database path: %w", err)
	}
	destinationDir, err = filepath.Abs(destinationDir)
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("resolve destination directory: %w", err)
	}

	if _, err := os.Stat(destinationDir); err == nil {
		return AcquisitionManifest{}, fmt.Errorf("destination already exists: %s", destinationDir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return AcquisitionManifest{}, fmt.Errorf("inspect destination: %w", err)
	}

	parentDir := filepath.Dir(destinationDir)
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return AcquisitionManifest{}, fmt.Errorf("create destination parent: %w", err)
	}

	if err := os.Mkdir(destinationDir, 0700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return AcquisitionManifest{}, fmt.Errorf("destination already exists: %s", destinationDir)
		}
		return AcquisitionManifest{}, fmt.Errorf("reserve destination: %w", err)
	}
	cleanupDestination := true
	defer func() {
		if cleanupDestination {
			_ = os.RemoveAll(destinationDir)
		}
	}()

	tempDir, err := os.MkdirTemp(parentDir, "."+filepath.Base(destinationDir)+".tmp-")
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("create temporary archive: %w", err)
	}
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.RemoveAll(tempDir)
		}
	}()

	sources := []struct {
		kind string
		path string
	}{
		{kind: "database", path: databasePath},
		{kind: "wal", path: databasePath + "-wal"},
		{kind: "shm", path: databasePath + "-shm"},
	}

	manifest := AcquisitionManifest{
		Format:                  "android-sqlite",
		SchemaVersion:           "1.0",
		AcquiredAt:              time.Now().UTC(),
		Source:                  databasePath,
		SourceProvenance:        options.SourceProvenance,
		StorageCryptoContext:    options.StorageCryptoContext,
		CarvingRecovery:         options.CarvingRecovery,
		MissingOptionalSidecars: []string{},
		AgentID:                 options.AgentID,
		DeviceSerialHash:        options.DeviceSerialHash,
		MountNamespace:          options.MountNamespace,
		HostOS:                  runtime.GOOS,
		StagingDir:              tempDir,
		StagingFSType:           options.StagingFSType,
		PublishMode:             "atomic-rename",
		OperatorUID:             options.OperatorUID,
		RedactionFlags:          options.RedactionFlags,
		WazuhRuleID:             options.WazuhRuleID,
		WazuhDecoder:            options.WazuhDecoder,
		SignerKeyID:             options.SignerKeyID,
		Errors:                  []string{},
	}
	if manifest.OperatorUID == "" {
		if currentUser, err := user.Current(); err == nil {
			manifest.OperatorUID = currentUser.Uid
		}
	}
	if manifest.MountNamespace == "" && runtime.GOOS == "linux" {
		if namespace, err := os.Readlink("/proc/self/ns/mnt"); err == nil {
			manifest.MountNamespace = namespace
		}
	}
	if runtime.GOOS == "windows" {
		manifest.PublishMode = "rename-with-reservation"
	}
	for _, source := range sources {
		file, err := copyAcquisitionFileWithOptions(source.path, tempDir, source.kind, options.StrictVerify, nil, nil)
		if err != nil {
			if source.kind != "database" && errors.Is(err, os.ErrNotExist) {
				manifest.MissingOptionalSidecars = append(manifest.MissingOptionalSidecars, source.kind)
				continue
			}
			return AcquisitionManifest{}, err
		}
		manifest.Files = append(manifest.Files, file)
		switch source.kind {
		case "database":
			if file.Size > 0 {
				manifest.WALToDBRatio = float64(manifest.WALSize) / float64(file.Size)
			}
		case "wal":
			manifest.WALPresent = true
			manifest.WALSize = file.Size
			manifest.WALSizeDelta = file.PostSize - file.PreSize
		case "shm":
			manifest.SHMPresent = true
			manifest.SHMSize = file.Size
		}
	}
	if manifest.WALPresent && manifest.Files[0].Size > 0 {
		manifest.WALToDBRatio = float64(manifest.WALSize) / float64(manifest.Files[0].Size)
	}
	manifest.JournalMode = sqliteJournalMode(databasePath)
	scoreAcquisitionManifest(&manifest)
	if err := signAcquisitionManifest(&manifest, options.SignerPrivateKey); err != nil {
		return AcquisitionManifest{}, err
	}

	manifestPath := filepath.Join(tempDir, "acquisition.json")
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("encode acquisition manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := os.WriteFile(manifestPath, manifestBytes, 0400); err != nil {
		return AcquisitionManifest{}, fmt.Errorf("write acquisition manifest: %w", err)
	}
	manifestHash, err := hashFile(manifestPath)
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("hash acquisition manifest: %w", err)
	}
	checksumPath := filepath.Join(tempDir, "acquisition.json.sha256")
	if err := os.WriteFile(checksumPath, []byte(manifestHash+"\n"), 0400); err != nil {
		return AcquisitionManifest{}, fmt.Errorf("write acquisition manifest checksum: %w", err)
	}
	checksumBytes, err := os.ReadFile(checksumPath)
	if err != nil {
		return AcquisitionManifest{}, fmt.Errorf("read acquisition manifest checksum: %w", err)
	}
	manifest.ChecksumFileSHA256 = strings.TrimSpace(string(checksumBytes))
	if manifest.ChecksumFileSHA256 != manifestHash {
		return AcquisitionManifest{}, fmt.Errorf("acquisition manifest checksum mismatch")
	}
	manifest.ManifestSHA256 = manifestHash

	if runtime.GOOS == "windows" {
		if err := os.Remove(destinationDir); err != nil {
			return AcquisitionManifest{}, fmt.Errorf("release destination reservation: %w", err)
		}
	}
	if err := os.Rename(tempDir, destinationDir); err != nil {
		return AcquisitionManifest{}, fmt.Errorf("publish acquisition archive: %w", err)
	}
	cleanupTemp = false
	cleanupDestination = false
	result = manifest
	return result, nil
}

const manifestSigningDomain = "link-tracker/acquisition-manifest/v1\x00"

func marshalManifestForSigning(manifest AcquisitionManifest) ([]byte, error) {
	manifest.ManifestSignature = ""
	return json.Marshal(manifest)
}

func signAcquisitionManifest(manifest *AcquisitionManifest, privateKey ed25519.PrivateKey) error {
	if len(privateKey) == 0 && manifest.SignerKeyID == "" {
		return nil
	}
	if len(privateKey) == 0 {
		return fmt.Errorf("signer private key is required when signer key ID is set")
	}
	if manifest.SignerKeyID == "" {
		return fmt.Errorf("signer key ID is required when signer private key is set")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("signer private key has invalid length %d", len(privateKey))
	}
	payload, err := marshalManifestForSigning(*manifest)
	if err != nil {
		return fmt.Errorf("encode acquisition manifest signing payload: %w", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(manifestSigningDomain), payload...))
	manifest.ManifestSignature = hex.EncodeToString(signature)
	if err := verifyAcquisitionManifestSignature(*manifest, privateKey.Public().(ed25519.PublicKey)); err != nil {
		return fmt.Errorf("verify newly signed acquisition manifest: %w", err)
	}
	return nil
}

func verifyAcquisitionManifestSignature(manifest AcquisitionManifest, publicKey ed25519.PublicKey) error {
	if manifest.ManifestSignature == "" {
		return fmt.Errorf("acquisition manifest signature is missing")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("signer public key has invalid length %d", len(publicKey))
	}
	signature, err := hex.DecodeString(manifest.ManifestSignature)
	if err != nil {
		return fmt.Errorf("decode acquisition manifest signature: %w", err)
	}
	payload, err := marshalManifestForSigning(manifest)
	if err != nil {
		return fmt.Errorf("encode acquisition manifest signing payload: %w", err)
	}
	if !ed25519.Verify(publicKey, append([]byte(manifestSigningDomain), payload...), signature) {
		return fmt.Errorf("acquisition manifest signature verification failed")
	}
	return nil
}

func verifyAcquisitionManifestArchive(archiveDir string, publicKey ed25519.PublicKey) error {
	manifestPath := filepath.Join(archiveDir, "acquisition.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read acquisition manifest: %w", err)
	}
	checksumBytes, err := os.ReadFile(filepath.Join(archiveDir, "acquisition.json.sha256"))
	if err != nil {
		return fmt.Errorf("read acquisition manifest checksum: %w", err)
	}
	hash := sha256.Sum256(manifestBytes)
	actualHash := hex.EncodeToString(hash[:])
	expectedHash := strings.TrimSpace(string(checksumBytes))
	if !constantTimeDigestEqual(expectedHash, actualHash) {
		return fmt.Errorf("acquisition manifest checksum mismatch")
	}
	var manifest AcquisitionManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fmt.Errorf("decode acquisition manifest: %w", err)
	}
	if err := verifyAcquisitionManifestSignature(manifest, publicKey); err != nil {
		return fmt.Errorf("verify acquisition manifest signature: %w", err)
	}
	return nil
}

func constantTimeDigestEqual(expected, actual string) bool {
	if len(expected) != sha256.Size*2 || len(actual) != sha256.Size*2 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}

func copyAcquisitionFileWithOptions(
	sourcePath, destinationDir, kind string,
	strictVerify bool,
	beforeCopy func() error,
	afterCopy func(string) error,
) (AcquisitionFile, error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("open %s source %s: %w", kind, sourcePath, err)
	}
	defer source.Close()

	sourceInfo, err := source.Stat()
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("inspect %s source %s: %w", kind, sourcePath, err)
	}
	if !sourceInfo.Mode().IsRegular() {
		return AcquisitionFile{}, fmt.Errorf("%s source is not a regular file: %s", kind, sourcePath)
	}

	name := filepath.Base(sourcePath)
	destinationPath := filepath.Join(destinationDir, name)
	destination, err := os.OpenFile(destinationPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("create archived %s file: %w", kind, err)
	}
	success := false
	defer func() {
		if !success {
			_ = destination.Close()
			_ = os.Remove(destinationPath)
		}
	}()

	if beforeCopy != nil {
		if err := beforeCopy(); err != nil {
			return AcquisitionFile{}, fmt.Errorf("prepare %s copy: %w", kind, err)
		}
	}

	hash := sha256.New()
	started := time.Now()
	written, copyErr := io.Copy(io.MultiWriter(destination, hash), source)
	copyDuration := time.Since(started)
	closeErr := destination.Close()
	if copyErr != nil {
		return AcquisitionFile{}, fmt.Errorf("copy %s source: %w", kind, copyErr)
	}
	if closeErr != nil {
		return AcquisitionFile{}, fmt.Errorf("close archived %s file: %w", kind, closeErr)
	}
	if afterCopy != nil {
		if err := afterCopy(destinationPath); err != nil {
			return AcquisitionFile{}, fmt.Errorf("post-copy %s hook: %w", kind, err)
		}
	}

	afterInfo, err := source.Stat()
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("reinspect %s source: %w", kind, err)
	}
	if afterInfo.Size() != sourceInfo.Size() || !afterInfo.ModTime().Equal(sourceInfo.ModTime()) {
		return AcquisitionFile{}, fmt.Errorf("%s source changed during acquisition", kind)
	}

	sourceHash := hex.EncodeToString(hash.Sum(nil))
	bytesPerSec := float64(0)
	if seconds := copyDuration.Seconds(); seconds > 0 {
		bytesPerSec = float64(written) / seconds
	}
	file := AcquisitionFile{
		Kind:           kind,
		Name:           name,
		Size:           written,
		SHA256:         sourceHash,
		PreSize:        sourceInfo.Size(),
		PostSize:       afterInfo.Size(),
		PreMtimeNS:     sourceInfo.ModTime().UnixNano(),
		PostMtimeNS:    afterInfo.ModTime().UnixNano(),
		CopyDurationMS: copyDuration.Milliseconds(),
		BytesPerSec:    bytesPerSec,
		StreamSHA256:   sourceHash,
	}

	if strictVerify {
		copiedHash, err := hashFile(destinationPath)
		if err != nil {
			return AcquisitionFile{}, fmt.Errorf("hash archived %s file: %w", kind, err)
		}
		match := constantTimeDigestEqual(copiedHash, sourceHash)
 		file.VerifySHA256 = copiedHash
		file.HashMatchBool = &match
		if !match {
			return AcquisitionFile{}, fmt.Errorf("archived %s hash does not match source", kind)
		}
	}

	success = true
	return file, nil
}

func sqliteJournalMode(databasePath string) string {
	file, err := os.Open(databasePath)
	if err != nil {
		return "unknown"
	}
	defer file.Close()

	header := make([]byte, 20)
	if _, err := io.ReadFull(file, header); err != nil ||
		string(header[:16]) != "SQLite format 3\x00" {
		return "unknown"
	}
	switch header[18] {
	case 1:
		return "rollback"
	case 2:
		return "wal"
	default:
		return "unknown"
	}
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

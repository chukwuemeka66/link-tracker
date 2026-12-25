package main

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	if manifest.ManifestSHA256 == "" {
		t.Fatal("manifest SHA-256 is empty")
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

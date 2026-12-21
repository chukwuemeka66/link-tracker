package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
	manifest, err := ArchiveAndroidSQLite(databasePath, destination)
	if err != nil {
		t.Fatalf("ArchiveAndroidSQLite() error = %v", err)
	}

	if manifest.Format != "android-sqlite" || len(manifest.Files) != 3 {
		t.Fatalf("manifest = %+v, want Android SQLite with three files", manifest)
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

	if _, err := ArchiveAndroidSQLite(databasePath, destination); err == nil {
		t.Fatal("ArchiveAndroidSQLite() succeeded for existing destination")
	}
}

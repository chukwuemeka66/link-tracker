package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type AcquisitionFile struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type AcquisitionManifest struct {
	Format     string            `json:"format"`
	AcquiredAt time.Time         `json:"acquired_at"`
	Source     string            `json:"source"`
	Files      []AcquisitionFile `json:"files"`
}

// ArchiveAndroidSQLite copies a database and its optional WAL/SHM sidecars into
// a new directory, hashes every copied file, and writes acquisition.json.
func ArchiveAndroidSQLite(databasePath, destinationDir string) (AcquisitionManifest, error) {
	if databasePath == "" {
		return AcquisitionManifest{}, fmt.Errorf("database path is required")
	}
	if destinationDir == "" {
		return AcquisitionManifest{}, fmt.Errorf("destination directory is required")
	}

	databasePath, err := filepath.Abs(databasePath)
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
		Format:     "android-sqlite",
		AcquiredAt: time.Now().UTC(),
		Source:     databasePath,
	}
	for _, source := range sources {
		file, err := copyAcquisitionFile(source.path, tempDir, source.kind)
		if err != nil {
			if source.kind != "database" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return AcquisitionManifest{}, err
		}
		manifest.Files = append(manifest.Files, file)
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

	if err := os.Rename(tempDir, destinationDir); err != nil {
		return AcquisitionManifest{}, fmt.Errorf("publish acquisition archive: %w", err)
	}
	cleanupTemp = false
	return manifest, nil
}

func copyAcquisitionFile(sourcePath, destinationDir, kind string) (AcquisitionFile, error) {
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

	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(destination, hash), source)
	closeErr := destination.Close()
	if copyErr != nil {
		return AcquisitionFile{}, fmt.Errorf("copy %s source: %w", kind, copyErr)
	}
	if closeErr != nil {
		return AcquisitionFile{}, fmt.Errorf("close archived %s file: %w", kind, closeErr)
	}

	afterInfo, err := source.Stat()
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("reinspect %s source: %w", kind, err)
	}
	if afterInfo.Size() != sourceInfo.Size() || !afterInfo.ModTime().Equal(sourceInfo.ModTime()) {
		return AcquisitionFile{}, fmt.Errorf("%s source changed during acquisition", kind)
	}

	copiedHash, err := hashFile(destinationPath)
	if err != nil {
		return AcquisitionFile{}, fmt.Errorf("hash archived %s file: %w", kind, err)
	}
	sourceHash := hex.EncodeToString(hash.Sum(nil))
	if copiedHash != sourceHash {
		return AcquisitionFile{}, fmt.Errorf("archived %s hash does not match source", kind)
	}

	return AcquisitionFile{
		Kind:   kind,
		Name:   name,
		Size:   written,
		SHA256: sourceHash,
	}, nil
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

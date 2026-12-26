package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCarveImageParallelRangesAndSparseArtifact(t *testing.T) {
	root := t.TempDir()
	sourcePath := filepath.Join(root, "image.bin")
	source := make([]byte, 1<<20)
	firstMagic := []byte("JPEG-CONTROLLED-MAGIC")
	secondMagic := []byte("PNG-CONTROLLED-MAGIC")
	copy(source[17:], firstMagic)
	copy(source[511:], secondMagic)
	if err := os.WriteFile(sourcePath, source, 0600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	reader, err := os.Open(sourcePath)
	if err != nil {
		t.Fatalf("open source: %v", err)
	}
	defer reader.Close()

	artifactDir := filepath.Join(root, "artifacts")
	result, err := CarveImage(
		context.Background(),
		reader,
		int64(len(source)),
		CarveOptions{
			Workers:       4,
			RangeSize:     512,
			CaptureLength: 64,
			ArtifactDir:   artifactDir,
			Signatures: []MagicSignature{
				{Name: "jpeg", MIME: "image/jpeg", Magic: firstMagic},
				{Name: "png", MIME: "image/png", Magic: secondMagic},
			},
		},
	)
	if err != nil {
		t.Fatalf("CarveImage() error = %v", err)
	}
	if len(result.Hits) != 2 ||
		result.Hits[0].Offset != 17 ||
		result.Hits[1].Offset != 511 ||
		result.WorkerCount != 4 ||
		result.BytesScanned <= 0 ||
		result.RangesScanned <= 0 ||
		result.DurationMS < 0 {
		t.Fatalf("CarveImage() result = %+v", result)
	}
	for _, hit := range result.Hits {
		if hit.SHA256 == "" || hit.ArtifactPath == "" {
			t.Fatalf("carve hit metadata = %+v", hit)
		}
		info, err := os.Stat(hit.ArtifactPath)
		if err != nil {
			t.Fatalf("stat sparse artifact: %v", err)
		}
		if info.Size() != hit.Offset+hit.Length {
			t.Fatalf(
				"sparse artifact size = %d, want %d",
				info.Size(),
				hit.Offset+hit.Length,
			)
		}
	}

	context := CarvingRecoveryContext{}
	ApplyCarveResult(&context, result)
	if context.BytesScanned != result.BytesScanned ||
		context.RangesScanned != result.RangesScanned ||
		context.WorkerCount != 4 ||
		len(context.CarvedMIMEMagicHits) != 2 ||
		context.CarveHitsByMIME["image/jpeg"] != 1 ||
		context.CarveHitsByMIME["image/png"] != 1 {
		t.Fatalf("archive carving context = %+v", context)
	}
	manifestBytes, err := json.Marshal(context)
	if err != nil {
		t.Fatalf("marshal archive carving context: %v", err)
	}
	if string(manifestBytes) == "" {
		t.Fatal("marshaled archive carving context is empty")
	}
}

func TestCarveImageRejectsUnsafeOptions(t *testing.T) {
	reader := &byteReader{data: []byte("data")}
	_, err := CarveImage(
		context.Background(),
		reader,
		int64(len(reader.data)),
		CarveOptions{
			RangeSize: maxCarveRangeSize + 1,
			Signatures: []MagicSignature{{
				Name: "test", MIME: "application/test", Magic: []byte("data"),
			}},
		},
	)
	if err == nil {
		t.Fatal("CarveImage() accepted oversized range")
	}

	_, err = CarveImage(
		context.Background(),
		reader,
		int64(len(reader.data)),
		CarveOptions{
			RangeSize: 4,
			Signatures: []MagicSignature{{
				Name: "test", MIME: "application/test", Magic: []byte("longer"),
			}},
		},
	)
	if err == nil {
		t.Fatal("CarveImage() accepted signature larger than range")
	}
}

type byteReader struct {
	data []byte
}

func (r *byteReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(r.data)) {
		return 0, os.ErrNotExist
	}
	n := copy(p, r.data[off:])
	if n < len(p) {
		return n, os.ErrNotExist
	}
	return n, nil
}

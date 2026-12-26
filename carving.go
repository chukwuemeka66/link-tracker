package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

const (
	defaultCarveRangeSize     int64 = 4 << 20
	maxCarveRangeSize         int64 = 16 << 20
	defaultCarveCaptureLength int64 = 64 << 10
	maxCarveCaptureLength     int64 = 1 << 20
	maxCarveWorkers                 = 64
	defaultMaxCarveRanges           = 1_000_000
	defaultMaxCarveHits             = 100_000
)

type MagicSignature struct {
	Name  string
	MIME  string
	Magic []byte
}

type CarveOptions struct {
	Workers       int
	RangeSize     int64
	MaxRanges     int
	MaxHits       int
	CaptureLength int64
	ArtifactDir   string
	Signatures    []MagicSignature
}

type CarveResult struct {
	Hits             []CarvedMIMEMagicHit
	BytesScanned     int64
	RangesScanned    int64
	WorkerCount      int
	IOWaitMS         int64
	DurationMS       int64
	BytesPerSec      float64
	BadBlocksSkipped int64
}

type RangeJob struct {
	Offset int64
	Length int64
}

type rangeReadResult struct {
	job    RangeJob
	data   []byte
	ioWait time.Duration
	err    error
}

func CarveImage(
	ctx context.Context,
	reader io.ReaderAt,
	sourceSize int64,
	options CarveOptions,
) (CarveResult, error) {
	if ctx == nil {
		return CarveResult{}, fmt.Errorf("carve context is required")
	}
	if reader == nil {
		return CarveResult{}, fmt.Errorf("carve reader is required")
	}
	if sourceSize <= 0 {
		return CarveResult{}, fmt.Errorf("carve source size must be positive")
	}
	normalized, err := normalizeCarveOptions(options)
	if err != nil {
		return CarveResult{}, err
	}
	jobs, err := buildRangeJobs(
		sourceSize,
		normalized.RangeSize,
		normalized.Signatures,
		normalized.MaxRanges,
	)
	if err != nil {
		return CarveResult{}, err
	}

	started := time.Now()
	jobsCh := make(chan RangeJob)
	resultsCh := make(chan rangeReadResult, normalized.Workers)
	var workers sync.WaitGroup
	workers.Add(normalized.Workers)
	for i := 0; i < normalized.Workers; i++ {
		go func() {
			defer workers.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobsCh:
					if !ok {
						return
					}
					data := make([]byte, int(job.Length))
					readStarted := time.Now()
					n, readErr := reader.ReadAt(data, job.Offset)
					ioWait := time.Since(readStarted)
					if readErr != nil && !errors.Is(readErr, io.EOF) {
						resultsCh <- rangeReadResult{
							job:    job,
							ioWait: ioWait,
							err:    readErr,
						}
						continue
					}
					if int64(n) != job.Length {
						resultsCh <- rangeReadResult{
							job:    job,
							ioWait: ioWait,
							err: fmt.Errorf(
								"read range at offset %d: got %d bytes, want %d",
								job.Offset,
								n,
								job.Length,
							),
						}
						continue
					}
					resultsCh <- rangeReadResult{
						job:    job,
						data:   data,
						ioWait: ioWait,
						err:    nil,
					}
				}
			}
		}()
	}

	sendErr := make(chan error, 1)
	go func() {
		defer close(jobsCh)
		for _, job := range jobs {
			select {
			case <-ctx.Done():
				sendErr <- ctx.Err()
				return
			case jobsCh <- job:
			}
		}
		sendErr <- nil
	}()

	go func() {
		workers.Wait()
		close(resultsCh)
	}()

	hits := make([]CarvedMIMEMagicHit, 0)
	seen := make(map[string]struct{})
	var bytesScanned int64
	var ioWaitMS int64
	var firstErr error
	for result := range resultsCh {
		if result.err != nil {
			ioWaitMS += result.ioWait.Milliseconds()
			if firstErr == nil {
				firstErr = result.err
			}
			continue
		}
		ioWaitMS += result.ioWait.Milliseconds()
		bytesScanned += int64(len(result.data))
		for _, signature := range normalized.Signatures {
			for offset := 0; ; {
				index := indexBytes(result.data[offset:], signature.Magic)
				if index < 0 {
					break
				}
				hitOffset := result.job.Offset + int64(offset+index)
				key := fmt.Sprintf("%s:%d:%s", signature.Name, hitOffset, signature.MIME)
				if _, exists := seen[key]; !exists {
					seen[key] = struct{}{}
					hit, hitErr := createCarveHit(
						reader,
						sourceSize,
						hitOffset,
						signature,
						normalized,
					)
					if hitErr != nil {
						if firstErr == nil {
							firstErr = hitErr
						}
					} else {
						hits = append(hits, hit)
					}
				}
				offset += index + len(signature.Magic)
				if offset >= len(result.data) {
					break
				}
			}
		}
	}
	if sendErrValue := <-sendErr; sendErrValue != nil && firstErr == nil {
		firstErr = sendErrValue
	}
	if firstErr != nil {
		return CarveResult{}, firstErr
	}
	if len(hits) > normalized.MaxHits {
		return CarveResult{}, fmt.Errorf(
			"carve hit count %d exceeds limit %d",
			len(hits),
			normalized.MaxHits,
		)
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Offset != hits[j].Offset {
			return hits[i].Offset < hits[j].Offset
		}
		return hits[i].MIMEType < hits[j].MIMEType
	})
	duration := time.Since(started)
	result := CarveResult{
		Hits:          hits,
		BytesScanned:  bytesScanned,
		RangesScanned: int64(len(jobs)),
		WorkerCount:   normalized.Workers,
		IOWaitMS:      ioWaitMS,
		DurationMS:    duration.Milliseconds(),
	}
	if duration.Seconds() > 0 {
		result.BytesPerSec = float64(bytesScanned) / duration.Seconds()
	}
	return result, nil
}

func normalizeCarveOptions(options CarveOptions) (CarveOptions, error) {
	if options.RangeSize <= 0 {
		options.RangeSize = defaultCarveRangeSize
	}
	if options.RangeSize > maxCarveRangeSize {
		return CarveOptions{}, fmt.Errorf(
			"carve range size %d exceeds limit %d",
			options.RangeSize,
			maxCarveRangeSize,
		)
	}
	if options.Workers <= 0 {
		options.Workers = runtime.GOMAXPROCS(0)
	}
	if options.Workers > maxCarveWorkers {
		options.Workers = maxCarveWorkers
	}
	if options.MaxRanges <= 0 {
		options.MaxRanges = defaultMaxCarveRanges
	}
	if options.MaxHits <= 0 {
		options.MaxHits = defaultMaxCarveHits
	}
	if options.CaptureLength <= 0 {
		options.CaptureLength = defaultCarveCaptureLength
	}
	if options.CaptureLength > maxCarveCaptureLength {
		return CarveOptions{}, fmt.Errorf(
			"capture length %d exceeds limit %d",
			options.CaptureLength,
			maxCarveCaptureLength,
		)
	}
	if len(options.Signatures) == 0 {
		return CarveOptions{}, fmt.Errorf("at least one carve signature is required")
	}
	for i := range options.Signatures {
		signature := &options.Signatures[i]
		if signature.Name == "" || signature.MIME == "" {
			return CarveOptions{}, fmt.Errorf("carve signature %d has empty name or MIME", i)
		}
		if len(signature.Magic) == 0 {
			return CarveOptions{}, fmt.Errorf("carve signature %d has empty magic", i)
		}
		if int64(len(signature.Magic)) > options.RangeSize {
			return CarveOptions{}, fmt.Errorf(
				"carve signature %d exceeds range size",
				i,
			)
		}
	}
	return options, nil
}

func buildRangeJobs(
	sourceSize, rangeSize int64,
	signatures []MagicSignature,
	maxRanges int,
) ([]RangeJob, error) {
	if sourceSize <= 0 || rangeSize <= 0 {
		return nil, fmt.Errorf("source size and range size must be positive")
	}
	overlap := int64(0)
	for _, signature := range signatures {
		if int64(len(signature.Magic))-1 > overlap {
			overlap = int64(len(signature.Magic)) - 1
		}
	}
	step := rangeSize - overlap
	if step <= 0 {
		return nil, fmt.Errorf("range size must exceed signature overlap")
	}
	rangeCount := (sourceSize-1)/step + 1
	if rangeCount > int64(maxRanges) {
		return nil, fmt.Errorf(
			"carve range count %d exceeds limit %d",
			rangeCount,
			maxRanges,
		)
	}
	jobs := make([]RangeJob, 0, int(rangeCount))
	for offset := int64(0); offset < sourceSize; offset += step {
		length := rangeSize
		if remaining := sourceSize - offset; remaining < length {
			length = remaining
		}
		jobs = append(jobs, RangeJob{Offset: offset, Length: length})
	}
	return jobs, nil
}

func createCarveHit(
	reader io.ReaderAt,
	sourceSize, hitOffset int64,
	signature MagicSignature,
	options CarveOptions,
) (CarvedMIMEMagicHit, error) {
	captureLength := options.CaptureLength
	if remaining := sourceSize - hitOffset; remaining < captureLength {
		captureLength = remaining
	}
	if captureLength <= 0 {
		return CarvedMIMEMagicHit{}, fmt.Errorf("carve hit has no capture bytes")
	}
	capture := make([]byte, int(captureLength))
	n, err := reader.ReadAt(capture, hitOffset)
	if err != nil && !errors.Is(err, io.EOF) {
		return CarvedMIMEMagicHit{}, fmt.Errorf("read carve capture: %w", err)
	}
	if int64(n) != captureLength {
		return CarvedMIMEMagicHit{}, fmt.Errorf(
			"read carve capture at offset %d: got %d bytes, want %d",
			hitOffset,
			n,
			captureLength,
		)
	}
	sum := sha256.Sum256(capture)
	hit := CarvedMIMEMagicHit{
		Offset:   hitOffset,
		Length:   captureLength,
		MIMEType: signature.MIME,
		Magic:    string(signature.Magic),
		SHA256:   hex.EncodeToString(sum[:]),
	}
	if options.ArtifactDir == "" {
		return hit, nil
	}
	if err := os.MkdirAll(options.ArtifactDir, 0700); err != nil {
		return CarvedMIMEMagicHit{}, fmt.Errorf("create carve artifact directory: %w", err)
	}
	artifactName := fmt.Sprintf("%016x-%s.bin", hitOffset, hit.SHA256)
	artifactPath := filepath.Join(options.ArtifactDir, artifactName)
	artifact, err := os.OpenFile(artifactPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return CarvedMIMEMagicHit{}, fmt.Errorf("create carve artifact: %w", err)
	}
	if errors.Is(err, os.ErrExist) {
		hit.ArtifactPath = artifactPath
		return hit, nil
	}
	if _, err := artifact.Seek(hitOffset, io.SeekStart); err != nil {
		_ = artifact.Close()
		return CarvedMIMEMagicHit{}, fmt.Errorf("seek carve artifact: %w", err)
	}
	if _, err := artifact.Write(capture); err != nil {
		_ = artifact.Close()
		_ = os.Remove(artifactPath)
		return CarvedMIMEMagicHit{}, fmt.Errorf("write carve artifact: %w", err)
	}
	if err := artifact.Close(); err != nil {
		_ = os.Remove(artifactPath)
		return CarvedMIMEMagicHit{}, fmt.Errorf("close carve artifact: %w", err)
	}
	hit.ArtifactPath = artifactPath
	return hit, nil
}

func indexBytes(data, separator []byte) int {
	if len(separator) == 0 || len(separator) > len(data) {
		return -1
	}
	for i := 0; i <= len(data)-len(separator); i++ {
		match := true
		for j := range separator {
			if data[i+j] != separator[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func ApplyCarveResult(context *CarvingRecoveryContext, result CarveResult) {
	if context == nil {
		return
	}
	context.BytesScanned += result.BytesScanned
	context.RangesScanned += result.RangesScanned
	context.WorkerCount = result.WorkerCount
	context.IOWaitMS += result.IOWaitMS
	context.DurationMS += result.DurationMS
	context.BadBlocksSkipped += result.BadBlocksSkipped
	context.CarvedMIMEMagicHits = append(
		context.CarvedMIMEMagicHits,
		result.Hits...,
	)
	if context.CarveHitsByMIME == nil {
		context.CarveHitsByMIME = make(map[string]int64)
	}
	for _, hit := range result.Hits {
		context.CarveHitsByMIME[hit.MIMEType]++
	}
	if context.DurationMS > 0 {
		context.BytesPerSec = float64(context.BytesScanned) / (float64(context.DurationMS) / 1000)
	}
}

package main

import (
	"math"
	"sync"
)

const (
	anomalyModelVersion = "ewma-zscore-v1"
	quarantineThreshold = 0.8
)

type anomalyBaselineKey struct {
	AgentID        string
	HostOS         string
	MountNamespace string
	Scope          string
}

type anomalyFeatureBaseline struct {
	Mean     float64
	Variance float64
	Count    uint64
}

type anomalyRegistry struct {
	mu         sync.Mutex
	baselines  map[anomalyBaselineKey]map[string]*anomalyFeatureBaseline
	categories map[anomalyBaselineKey]map[operatorHostKey]uint64
}

type operatorHostKey struct {
	OperatorUID      string
	DeviceSerialHash string
	MountNamespace   string
}

type anomalyFeatureVector struct {
	WALToDBRatioZ    float64
	WALDeltaRatio    float64
	CopyThroughputZ  float64
	DurationPerMB    float64
	SizeDriftFlag    float64
	MtimeDeltaNS     float64
	MissingSidecars  float64
	HashMismatchRate float64
	OperatorNovelty  float64
	ErrorCount       float64
}

var defaultAnomalyRegistry = &anomalyRegistry{
	baselines:  make(map[anomalyBaselineKey]map[string]*anomalyFeatureBaseline),
	categories: make(map[anomalyBaselineKey]map[operatorHostKey]uint64),
}

func (r *anomalyRegistry) score(
	key anomalyBaselineKey,
	features anomalyFeatureVector,
	operatorHost operatorHostKey,
) (float64, bool) {
	score, quarantine, _ := r.scoreWithZScores(key, features, operatorHost)
	return score, quarantine
}

func (r *anomalyRegistry) scoreWithZScores(
	key anomalyBaselineKey,
	features anomalyFeatureVector,
	operatorHost operatorHostKey,
) (float64, bool, map[string]float64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.baselines[key] == nil {
		r.baselines[key] = make(map[string]*anomalyFeatureBaseline)
	}
	if r.categories[key] == nil {
		r.categories[key] = make(map[operatorHostKey]uint64)
	}

	values := map[string]float64{
		"wal_to_db_ratio_z":  features.WALToDBRatioZ,
		"wal_delta_ratio":    features.WALDeltaRatio,
		"copy_throughput_z":  features.CopyThroughputZ,
		"duration_per_mb":    features.DurationPerMB,
		"size_drift_flag":    features.SizeDriftFlag,
		"mtime_delta_ns":     features.MtimeDeltaNS,
		"missing_sidecars":   features.MissingSidecars,
		"hash_mismatch_rate": features.HashMismatchRate,
		"error_count":        features.ErrorCount,
	}

	maxZ := float64(0)
	zScores := make(map[string]float64, len(values))
	for name, value := range values {
		baseline := r.baselines[key][name]
		if baseline == nil {
			baseline = &anomalyFeatureBaseline{}
			r.baselines[key][name] = baseline
		}
		z := baseline.zScore(value)
		zScores[name] = z
		if math.Abs(z) > maxZ {
			maxZ = math.Abs(z)
		}
		baseline.observe(value)
	}

	categoryCount := r.categories[key][operatorHost]
	hasPriorCategory := false
	for _, count := range r.categories[key] {
		if count > 0 {
			hasPriorCategory = true
			break
		}
	}
	r.categories[key][operatorHost]++
	novelty := float64(0)
	if categoryCount == 0 && hasPriorCategory {
		novelty = features.OperatorNovelty
	}

	score := 1 - math.Exp(-maxZ/3)
	if novelty > score {
		score = novelty
	}
	score = math.Max(0, math.Min(1, score))
	return score, score >= quarantineThreshold, zScores
}

func (b *anomalyFeatureBaseline) zScore(value float64) float64 {
	if b.Count == 0 {
		return 0
	}
	delta := value - b.Mean
	if b.Variance <= 1e-12 {
		if math.Abs(delta) <= 1e-12 {
			return 0
		}
		return math.Copysign(1, delta)
	}
	return delta / math.Sqrt(b.Variance)
}

func (b *anomalyFeatureBaseline) observe(value float64) {
	const alpha = 0.2
	if b.Count == 0 {
		b.Mean = value
		b.Variance = 0
		b.Count = 1
		return
	}
	delta := value - b.Mean
	b.Mean += alpha * delta
	b.Variance = (1 - alpha) * (b.Variance + alpha*delta*delta)
	b.Count++
}

func scoreAcquisitionManifest(manifest *AcquisitionManifest) {
	key := anomalyBaselineKey{
		AgentID:        manifest.AgentID,
		HostOS:         manifest.HostOS,
		MountNamespace: manifest.MountNamespace,
		Scope:          "manifest",
	}
	operatorHost := operatorHostKey{
		OperatorUID:      manifest.OperatorUID,
		DeviceSerialHash: manifest.DeviceSerialHash,
		MountNamespace:   manifest.MountNamespace,
	}
	features := manifestAnomalyFeatures(manifest)
	manifest.AnomalyScore, manifest.QuarantineRecommended, manifest.TopAnomalyZScores =
		defaultAnomalyRegistry.scoreWithZScores(key, features, operatorHost)
	manifest.TopAnomalyZScores = topAnomalyZScores(manifest.TopAnomalyZScores, 5)
	manifest.ModelVersion = anomalyModelVersion

	for i := range manifest.Files {
		scoreAcquisitionFile(manifest, &manifest.Files[i])
	}
}

func scoreAcquisitionFile(manifest *AcquisitionManifest, file *AcquisitionFile) {
	key := anomalyBaselineKey{
		AgentID:        manifest.AgentID,
		HostOS:         manifest.HostOS,
		MountNamespace: manifest.MountNamespace,
		Scope:          "file",
	}
	operatorHost := operatorHostKey{
		OperatorUID:      manifest.OperatorUID,
		DeviceSerialHash: manifest.DeviceSerialHash,
		MountNamespace:   manifest.MountNamespace,
	}
	features := fileAnomalyFeatures(manifest, file)
	file.AnomalyScore, file.QuarantineRecommended =
		defaultAnomalyRegistry.score(key, features, operatorHost)
	file.ModelVersion = anomalyModelVersion
}

func manifestAnomalyFeatures(manifest *AcquisitionManifest) anomalyFeatureVector {
	var throughputSum float64
	var maxDurationPerMB float64
	var maxMtimeDelta int64
	sizeDrift := float64(0)
	hashMismatchCount := float64(0)
	hashCheckedCount := float64(0)

	for _, file := range manifest.Files {
		throughputSum += file.BytesPerSec
		durationPerMB := float64(file.CopyDurationMS) /
			math.Max(float64(file.Size)/1e6, 1)
		if durationPerMB > maxDurationPerMB {
			maxDurationPerMB = durationPerMB
		}
		mtimeDelta := file.PostMtimeNS - file.PreMtimeNS
		if mtimeDelta > maxMtimeDelta {
			maxMtimeDelta = mtimeDelta
		}
		if file.PostSize != file.PreSize {
			sizeDrift = 1
		}
		if file.HashMatchBool != nil {
			hashCheckedCount++
			if !*file.HashMatchBool {
				hashMismatchCount++
			}
		}
	}

	throughput := float64(0)
	if len(manifest.Files) > 0 {
		throughput = throughputSum / float64(len(manifest.Files))
	}
	hashMismatchRate := float64(0)
	if hashCheckedCount > 0 {
		hashMismatchRate = hashMismatchCount / hashCheckedCount
	}

	return anomalyFeatureVector{
		WALToDBRatioZ:    manifest.WALToDBRatio,
		WALDeltaRatio:    float64(manifest.WALSizeDelta) / math.Max(float64(manifest.WALSize), 1),
		CopyThroughputZ:  throughput,
		DurationPerMB:    maxDurationPerMB,
		SizeDriftFlag:    sizeDrift,
		MtimeDeltaNS:     float64(maxMtimeDelta),
		MissingSidecars:  float64(len(manifest.MissingOptionalSidecars)),
		HashMismatchRate: hashMismatchRate,
		OperatorNovelty:  1,
		ErrorCount:       float64(len(manifest.Errors)),
	}
}

func fileAnomalyFeatures(manifest *AcquisitionManifest, file *AcquisitionFile) anomalyFeatureVector {
	durationPerMB := float64(file.CopyDurationMS) /
		math.Max(float64(file.Size)/1e6, 1)
	sizeDrift := float64(0)
	if file.PostSize != file.PreSize {
		sizeDrift = 1
	}
	hashMismatch := float64(0)
	if file.HashMatchBool != nil && !*file.HashMatchBool {
		hashMismatch = 1
	}

	return anomalyFeatureVector{
		WALToDBRatioZ:    manifest.WALToDBRatio,
		WALDeltaRatio:    float64(manifest.WALSizeDelta) / math.Max(float64(manifest.WALSize), 1),
		CopyThroughputZ:  file.BytesPerSec,
		DurationPerMB:    durationPerMB,
		SizeDriftFlag:    sizeDrift,
		MtimeDeltaNS:     float64(file.PostMtimeNS - file.PreMtimeNS),
		MissingSidecars:  float64(len(manifest.MissingOptionalSidecars)),
		HashMismatchRate: hashMismatch,
		OperatorNovelty:  1,
		ErrorCount:       float64(len(manifest.Errors)),
	}
}

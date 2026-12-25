package main

// The compactor's object-store transfers, read from the rendered child
// document and modeled on Mimir 3.1.1. Mimir has no byte-rate limit for object
// storage, so the generated config bounds how many transfers the compactor
// holds open to MinIO at once (mimirCompactorConfig).

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// Mimir 3.1.1 defaults for the compactor's transfer settings. A child runs
// with these whenever the rendered document omits the key.
const (
	// -compactor.block-sync-concurrency
	mimirDefaultBlockSyncConcurrency = 8
	// -compactor.max-per-block-upload-concurrency
	mimirDefaultMaxPerBlockUploadConcurrency = 8
)

// Parts in flight for each file the S3 client uploads. The thanos objstore s3
// Upload pins minio-go's NumThreads to 4, and Mimir 3.1.1 has no setting for
// it, so the compactor's settings can only bound the number of files.
const mimirS3PartsInFlightPerFile = 4

// The compactor's transfer settings as the child runs them.
type mimirCompactorTransfers struct {
	blockSyncConcurrency         int
	maxPerBlockUploadConcurrency int
}

// Renders the complete child document, the same one renderMimirConfig writes,
// and reads back the compactor's transfer settings. An omitted key keeps
// Mimir's default.
func renderedMimirCompactorTransfers(t *testing.T) mimirCompactorTransfers {
	t.Helper()
	hostSettings := &HostSettings{
		Routes: map[string]string{
			"edge-a": "192.0.2.10",
			"edge-b": "192.0.2.11",
			"minio":  "192.0.2.20",
		},
	}
	grafanaConfig := &GrafanaConfig{
		Minio: &MinioConfig{Hostname: "minio"},
	}
	rendered, err := yaml.Marshal(mimirConfig("edge-a", "192.0.2.10", 3201, 16491, 16493, hostSettings, []string{"edge-a", "edge-b"}, grafanaConfig))
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Compactor struct {
			BlockSyncConcurrency *int `yaml:"block_sync_concurrency"`
		} `yaml:"compactor"`
		Limits struct {
			CompactorMaxPerBlockUploadConcurrency *int `yaml:"compactor_max_per_block_upload_concurrency"`
		} `yaml:"limits"`
	}
	if err := yaml.Unmarshal(rendered, &parsed); err != nil {
		t.Fatal(err)
	}
	transfers := mimirCompactorTransfers{
		blockSyncConcurrency:         mimirDefaultBlockSyncConcurrency,
		maxPerBlockUploadConcurrency: mimirDefaultMaxPerBlockUploadConcurrency,
	}
	if parsed.Compactor.BlockSyncConcurrency != nil {
		transfers.blockSyncConcurrency = *parsed.Compactor.BlockSyncConcurrency
	}
	if parsed.Limits.CompactorMaxPerBlockUploadConcurrency != nil {
		transfers.maxPerBlockUploadConcurrency = *parsed.Limits.CompactorMaxPerBlockUploadConcurrency
	}
	return transfers
}

// The most GET streams one compaction job holds open. bucket_compactor.go
// downloads up to block_sync_concurrency source blocks at once (dskit
// ForEachJob treats a value below 1 as one stream per block), and
// block.Download fetches one block's files one at a time.
func (self mimirCompactorTransfers) downloadStreams(sourceBlockCount int) int {
	if self.blockSyncConcurrency < 1 {
		return sourceBlockCount
	}
	return min(sourceBlockCount, self.blockSyncConcurrency)
}

// The most part uploads in flight while one job uploads its output block.
// block.Upload sends the index beside up to
// compactor_max_per_block_upload_concurrency segment files, each with
// mimirS3PartsInFlightPerFile parts in flight.
func (self mimirCompactorTransfers) uploadPartsInFlight(segmentFileCount int) int {
	return (min(segmentFileCount, self.maxPerBlockUploadConcurrency) + 1) * mimirS3PartsInFlightPerFile
}

// From 2026-12-10 to 12-12 the nightly 24h compaction ran on crisp. It read two
// 12h blocks (14 GB) from edge-5's MinIO over 2 streams at up to 5.6 Gb/s, and
// wrote the 14.6 GB block back as 26 segment files and a 0.6 GB index with up
// to 36 part uploads in flight, at about 9 Gb/s for 13 s. Each night the write
// congested the path from crisp to edge-5 for about 15 s and failed 200-740
// Redis dials a minute across the fleet. The compactor now moves one source
// block and one segment file at a time: one GET stream, and at most 8 part
// uploads (a segment's 4 beside the index's 4).
func TestMimirCompactorBoundsObjectStoreTransfers(t *testing.T) {
	transfers := renderedMimirCompactorTransfers(t)
	// Mimir fails every compaction job when this is below 1
	// (NewBucketCompactor)
	if transfers.maxPerBlockUploadConcurrency < 1 {
		t.Fatalf("compactor_max_per_block_upload_concurrency = %d, Mimir requires at least 1", transfers.maxPerBlockUploadConcurrency)
	}
	for _, job := range []struct {
		name             string
		sourceBlockCount int
		segmentFileCount int
	}{
		{name: "nightly 24h job, two 12h blocks", sourceBlockCount: 2, segmentFileCount: 26},
		{name: "12h job, six 2h blocks", sourceBlockCount: 6, segmentFileCount: 14},
		// one block per ingester at replication factor 3
		{name: "first-level 2h job, six ingester blocks", sourceBlockCount: 6, segmentFileCount: 3},
	} {
		t.Run(job.name, func(t *testing.T) {
			if streams := transfers.downloadStreams(job.sourceBlockCount); streams != 1 {
				t.Errorf("GET streams = %d, want 1 (block_sync_concurrency %d)", streams, transfers.blockSyncConcurrency)
			}
			if parts := transfers.uploadPartsInFlight(job.segmentFileCount); 2*mimirS3PartsInFlightPerFile < parts {
				t.Errorf("part uploads in flight = %d, want at most %d (compactor_max_per_block_upload_concurrency %d)", parts, 2*mimirS3PartsInFlightPerFile, transfers.maxPerBlockUploadConcurrency)
			}
		})
	}
}

# Link Tracker

A standalone Go package for creating tracking links and recording click requests.

See [Forensic Software Suite Design](FORENSIC_SUITE_DESIGN.md) for the
per-job input and evidence-output contracts for data recovery, carving,
digital/mobile forensics, partition recovery, and backup/restore.

## Usage

```go
token, err := CreateTrackingLink("https://example.org/destination")
```

Run the tests with:

```sh
go test ./...
```

## Suite configuration

`LoadSuiteConfig` reads and validates the core deployment settings. It loads
`.env` from the working directory, or from `DOTENV_PATH` when set. Variables
already present in the process/container environment take precedence over
`.env`, so Docker Compose environment entries and CI secrets win. A missing
`.env` is ignored; malformed lines and read/permission errors are returned.
Copy `.env.example` to a protected environment file, set the values in your
secret manager or deployment platform, and never commit the resulting secrets.

The configuration requires:

- `CAMERA_STREAM_URL` (`rtsp`, `http`, or `https`)
- `AUTHORIZED_TARGETS` (comma-separated CIDR ranges or hostnames)
- At least one of `SOURCE_IMAGE_PATHS` or `SOURCE_DISK_PATHS`
- `SNAPSHOT_DIR`, `SNAPSHOT_INTERVAL_SEC`, `DASHBOARD_ADDR`,
  `CARVED_ARTIFACT_DIR`, `SQLITE_OUTPUT_DIR`, and
  `ARCHIVE_OUTPUT_DIR`
- `AES_256_GCM_KEY_BASE64`, a base64-encoded 32-byte AES-256-GCM key
- `API_AUTH_TOKEN` and `DASHBOARD_AUTH_TOKEN`
- `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`, `SPLUNK_HEC_INDEX`, and
  `SPLUNK_HEC_INSECURE_SKIP_VERIFY`
- `OLLAMA_HOST`, a reachable HTTP(S) Ollama endpoint, and `OLLAMA_MODEL`,
  a model tag such as `llama3.2:3b`

The loader validates camera/HEC URLs, authorized targets, key length, positive
snapshot intervals, dashboard listen addresses, and boolean TLS settings. It
also requires auth tokens of at least 32 characters and validates the Ollama
endpoint/model. It does not create directories or persist secrets.

## Container quickstart

The repository includes a multi-stage `Dockerfile` and `compose.yml`. The
container loads the environment from `.env`, mounts the configured evidence
and output paths, and exposes the dashboard on port 8080.

The compose stack also runs Ollama in local/offline mode and exposes the
optional CCTV monitor on host port 8081. The suite remains on host port 8080,
so the two services do not collide. `OLLAMA_NO_CLOUD=true` disables cloud
model/tag hydration; the named `ollama_models` volume persists local models.
The `ollama-model-puller` service pulls `OLLAMA_MODEL` before the suite starts.

```sh
docker compose up -d --build
docker compose logs -f suite
docker compose ps -a
```

The suite connects to the private Ollama network, exposes the dashboard only
on loopback, and uses segmented networks and hardened container settings.
The dashboard serves `/healthz`, `/readyz`, and snapshot files under
`/snapshots/`. The current entrypoint validates configuration and serves the
dashboard; camera capture and forensic processing remain separate workflows.

## Android SQLite acquisition

Archive a database together with any existing `-wal` and `-shm` sidecars:

```go
manifest, err := ArchiveAndroidSQLite(
    "/path/to/messages.db",
    "/isolated/acquisition/messages",
)
```

The destination directory must not already exist. The archive contains the
copied database files and `acquisition.json`, which records each file's size and
SHA-256 hash. The database is required; WAL and SHM sidecars are optional.

The manifest supports optional forensic provenance and storage context through
`ArchiveOptions.SourceProvenance`, `ArchiveOptions.StorageCryptoContext`, and
`ArchiveOptions.CarvingRecovery`. These records include platform/account,
acquisition method, authorization reference, partition/filesystem mapping,
lawful key-escrow status, bad-block and raw-image offsets, SQLite freelist and
unallocated-page counts, recovered WAL frame ranges, rollback-journal status,
and metadata-only carved MIME/magic hits. Raw carved blobs are intentionally
not embedded in `acquisition.json`.

For authorship, set `SignerPrivateKey` and `SignerKeyID` in `ArchiveOptions`.
The signer is an Ed25519 private key; `SignerKeyID` identifies the matching
public key. The manifest signature is computed over the domain-separated,
compact JSON of the manifest with `manifest_signature` omitted and
`signer_key_id` included. Verification uses the same payload and public key.
`ManifestSHA256` remains the hash of the serialized `acquisition.json` file,
while `ManifestSignature` proves authorship.

Each manifest and file receives an EWMA z-score anomaly result. The baseline is
keyed by agent ID, host OS, and mount namespace. Set `WazuhLogPath` in
`ArchiveOptions` (or the `WAZUH_LOG_PATH` environment variable) to append a
newline-delimited JSON event for both successful and failed acquisitions:

```go
manifest, err := ArchiveAndroidSQLiteWithOptions(
 "/path/to/messages.db",
 "/isolated/acquisition/messages",
 ArchiveOptions{
  AgentID:      "agent-1",
  WazuhLogPath: "/var/ossec/logs/alerts/android-sqlite.json",
 },
)
```

The event uses the exact `integration`, `event_type`, manifest/checksum,
provenance, file-integrity, and `ml` fields shown in the Wazuh contract. It
also includes the acquisition manifest and Ollama triage on success.

The contract version is recorded as `schema_version`. Wazuh rule/decoder
alignment is supplied through `WazuhRuleID` and `WazuhDecoder`; redaction
flags are supplied through `RedactionFlags`. The checked-in
`wazuh/decoder.xml` and `wazuh/rules.xml` provide a JSON decoder and alerts
for signature/checksum verification failures, unexpected staging writes, and
repeated quarantine recommendations.

For deterministic localhost Ollama triage, configure an endpoint and model:

```go
manifest, err := ArchiveAndroidSQLiteWithOptions(
 "/path/to/messages.db",
 "/isolated/acquisition/messages",
 ArchiveOptions{
  OllamaEndpoint: "http://127.0.0.1:11434",
  OllamaModel:    "llama3.2:3b",
  OllamaTimeout:  15 * time.Second,
 },
)
```

The endpoint must use `localhost` or a loopback IP. The request contains only
redacted, structured features: SQLite schema/table names, WAL/freelist counts,
MIME-hit histograms, top anomaly z-scores, error codes, and correlation IDs.
The model cannot decide hash validity. The response is restricted to
`artifact_class`, `recommended_carvers`, `confidence`,
`quarantine_recommended`, and `rationale`; unknown fields are rejected.
Quarantine is forced on when anomaly quarantine or acquisition errors require
review.

When `ArchiveOptions.OllamaTimeout` is non-positive, `OLLAMA_TIMEOUT` is parsed
as a Go duration (for example, `180s` or `3m`). A positive explicit option
takes precedence. If neither supplies a positive duration, triage uses its
15-second default.

Ollama triage includes schema version, prompt/model SHA-256 digests,
redaction flags, confidence, and rationale. The model's output fields are
validated, while prompt/model digest and redaction metadata are added by the
local caller.

## Read-only container inspection

Inspect an archive without allowing the container to access the network or
modify the mounted acquisition:

```sh
sh scripts/inspect-android-sqlite.sh \
  /isolated/acquisition/messages \
  /isolated/reports/messages
```

The output directory must not already exist. The script builds the local
inspection image and runs it with:

- The acquisition mounted read-only
- A read-only container root filesystem
- No network access
- No Linux capabilities
- No-new-privileges enabled
- A private writable `/tmp` for a temporary SQLite copy

Before SQLite opens the copy, the container verifies every manifest file's size
and SHA-256. The resulting `inspection.json` records database metadata,
integrity-check results, SQLite schema, journal mode, and WAL/SHM metadata.
SQLite runs with `-readonly` and `PRAGMA query_only=ON`.

## Controlled SQLite recovery fixtures

Generate deterministic DELETE-journal and WAL fixtures with exact ground truth:

```sh
python scripts/generate-sqlite-fixtures.py --output /tmp/sqlite-fixtures
```

The generator uses only the Python standard library and refuses to overwrite an
existing output directory. It creates:

- `delete.db` and its crash-preserved `delete.db-journal`
- `wal.db`, `wal.db-wal`, and `wal.db-shm`
- `ground-truth.json`

The ground truth records the known deleted row, expected visible/recovered rows,
page size, rollback-journal records, WAL frame offsets, and raw payload offsets.
The generator intentionally exits helper processes without normal SQLite
cleanup so the rollback journal and uncheckpointed WAL frames remain intact.

## Parallel offset carving

`CarveImage` uses a bounded worker pool and deterministic overlapping range
jobs. It accepts any `io.ReaderAt`, so large images can be carved by offset
without loading the full artifact into memory. Range size, worker count,
capture size, hit count, and range count are capped.

The caller supplies magic signatures and may set `ArtifactDir`. When set,
raw captures are written as sparse files with source offsets preserved;
`acquisition.json` receives metadata only through `ApplyCarveResult`. The
contract records bytes/ranges scanned, worker count, I/O wait, duration,
throughput, bad-block skips, and carve hits by MIME.

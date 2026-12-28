# Forensic Software Suite Design

## Purpose

This document specifies the inputs and evidence outputs for five forensic
workflows. It is a contract for future implementation and for callers that
need deterministic, auditable behavior.

The design keeps deployment configuration separate from job configuration.
`SuiteConfig` remains responsible for shared service settings. Software-specific
inputs belong to a per-job request or options object so that one suite process
can run multiple cases without reloading global configuration.

## Configuration boundary

`SuiteConfig` contains shared deployment settings such as source paths,
dashboard address, output directories, authentication, and the AES-256-GCM
key. The following settings are not added to `SuiteConfig`:

- case-specific source metadata;
- filesystem and partition geometry;
- per-job signature lists;
- restore and overwrite policy;
- custody identifiers;
- per-job encryption parameters.

Each workflow receives a typed `...Options` or `...Job` object. Environment
variables may supply defaults, but a request must be able to override those
defaults. Secret values must be loaded only where required and must never be
written to evidence manifests.

All job definitions include:

- `schema_version`: the contract version for the request;
- `job_id`: a caller-provided unique identifier;
- `case_id`: the case or custody identifier;
- `source`: the source image, disk, or file handle;
- `dry_run`: whether the job may modify evidence or a target;
- `started_at`, `completed_at`, and `status`;
- `warnings` and `errors`.

## Common evidence rules

Every evidence output must be:

- deterministic for the same input and options;
- written to a new directory or atomically published;
- accompanied by a SHA-256 digest for every copied or generated blob;
- timestamped in UTC with an explicit timezone offset where relevant;
- signed or integrity-checked when the deployment provides a signing key;
- free of raw secret material.

Evidence manifests use a stable, versioned JSON schema. Unknown fields in
incoming job requests are rejected. Output fields are omitted only when the
field is not applicable, not when a value is unknown.

The following statuses are used across workflows:

- `accepted`: request validated and queued;
- `running`: processing has started;
- `completed`: processing finished without errors;
- `completed_with_warnings`: processing finished with recoverable warnings;
- `failed`: processing failed and no complete evidence was produced;
- `dry_run`: validation and candidate generation completed without writes.

## 1. Data recovery

### Inputs

Use a `DataRecoveryOptions` object with:

| Field | Type | Meaning |
|---|---|---|
| `source_handle` | opaque handle/path | Read-only block or file handle |
| `filesystem_type` | enum | `NTFS`, `EXFAT`, `FAT32`, `EXT4`, or `APFS` |
| `sector_size` | integer | `512` or `4096` |
| `mft_map` | structured map | NTFS MFT entries and extents |
| `inode_map` | structured map | ext4/APFS inode metadata |
| `cluster_map` | structured map | FAT/exFAT/NTFS cluster allocation |
| `bad_sector_retry_policy` | object | retry count, delay, and terminal behavior |

The source handle must be opened read-only. The filesystem type and sector size
must be compatible with the supplied maps. A map entry must include source
offset, length, allocation state, and a stable entry identifier.

### Output

Emit `DataRecoveryManifest`:

| Field | Meaning |
|---|---|
| `recovered_files[]` | recovered file records |
| `original_path` | path observed in the filesystem metadata |
| `original_mtime`, `original_ctime`, `original_atime` | source timestamps |
| `integrity_status` | `verified`, `partial`, or `failed` |
| `sha256` | digest of the recovered file |
| `source_offset` | offset in the source image or disk |
| `bytes_recovered` | number of bytes written |
| `bad_sector_retries` | retry count and retry outcomes |

The manifest must distinguish a complete recovery from a partial recovery.
The original path and timestamps are evidence metadata, not a statement that
the recovered content is intact.

## 2. File carving

### Inputs

Use the existing `CarveOptions` shape and extend it with:

| Field | Type | Meaning |
|---|---|---|
| `signatures[]` | `MagicSignature` | header/footer magic signatures |
| `max_carve_size` | integer | maximum bytes captured per hit |
| `alignment` | integer | required source offset alignment |
| `chunk_overlap` | integer | overlap between scan ranges |
| `artifact_dir` | path | existing `CarveOptions.ArtifactDir` |

The existing `MagicSignature` supports header signatures, but footer signatures
and fragmentation status require an explicit signature record:

```go
type CarveSignature struct {
    Name       string
    MIME       string
    HeaderMagic []byte
    FooterMagic []byte
    MaxSize     int64
}
```

The existing `CarveOptions.Signatures []MagicSignature` can remain for
compatibility, while new callers use `CarveSignature`. `CarveOptions` should
also expose `Alignment`, `ChunkOverlap`, and `MaxCarveSize`.

The initial signature catalog is:

| Format | Extension | Header hex | Footer / trailer hex | Max carve bytes | Overlap / alignment |
|---|---|---|---|---:|---:|
| JPEG | `.jpg` | `FFD8FF` | `FFD9` | 67,108,864 (64 MiB) | 512 B |
| PNG | `.png` | `89504E470D0A1A0A` | `49454E44AE426082` | 67,108,864 (64 MiB) | 512 B |
| PDF | `.pdf` | `255044462D` | `2525454F46` | 134,217,728 (128 MiB) | 512 B |
| SQLite 3 | `.sqlite` | `53514C69746520666F726D6174203300` | Page-size multiple | 268,435,456 (256 MiB) | 4096 B |
| ZIP / OOXML / APK | `.zip` | `504B0304` | `504B0506` | 536,870,912 (512 MiB) | 512 B |

The catalog values are normative. `MaxCarveSize` is an inclusive upper bound
for a recovered artifact. The overlap/alignment value is the required scan
alignment; a range may overlap the previous range by this amount only when
the carve algorithm uses overlapping ranges.

For SQLite, a valid trailer is not a fixed byte sequence. A candidate ends at
the first page boundary that satisfies the database page size and the
configured maximum size. The database header's page-size field must be
validated before accepting this boundary.

For ZIP-based formats, `504B0506` is the EOCD signature. The EOCD record has
a variable-length comment, so the footer match must parse the EOCD record and
validate the comment length before the artifact is accepted. A ZIP archive
with a central-directory offset or size that exceeds the candidate range is
invalid.

### Output

Use `CarveResult` plus `CarvedMIMEMagicHit`. A hit contains:

| Field | Meaning |
|---|---|
| `offset_range` | start and end offset in the source |
| `signature_match` | matched header/footer signature |
| `artifact_path` | path to the carved blob |
| `fragmentation_flag` | `none`, `suspected`, or `confirmed` |
| `sha256` | digest of the carved blob |

Raw blobs belong in `ArtifactDir`; acquisition manifests receive metadata
only. The existing `ApplyCarveResult` behavior is the reference.

## 3. Digital/mobile forensics

### Inputs

Use a `DigitalForensicsOptions` object with:

| Field | Type | Meaning |
|---|---|---|
| `image_metadata` | object | logical or physical image identity and acquisition hash |
| `database_path` | path | SQLite database source |
| `wal_path`, `journal_path`, `freelist_path` | paths | optional recovery sidecars |
| `sqlite_output_dir` | path | existing `SQLiteOutputDir` |
| `app_schema_version` | string | application database schema version |
| `timezone_offset` | string | source timezone offset or UTC offset |
| `chain_of_custody_id` | string | case custody identifier |

The existing `ArchiveOptions.SourceProvenance`, `StorageCryptoContext`, and
`CarvingRecoveryContext` are the base evidence context. `SourceProvenance`
must carry the case ID and timezone offset. `ArchiveOptions` must carry the
chain-of-custody identifier through a new `ChainOfCustodyID` field.

SQLite WAL parsing uses:

| Structure | Signature / offset | Key fields to parse first | Safe mode default |
|---|---|---|---|
| SQLite WAL | `-wal` header magic `377F0682` or `377F0683` | Page size, salt1/salt2, checksum1/checksum2, frame commit count | Copy snapshot before read |

The WAL parser must copy a snapshot of the database and all relevant sidecars
before opening the copied database for recovery. The snapshot must include
the `-wal` file and, when present, the `-shm` file. The parser must validate
the WAL magic, page size, salt values, and frame checksum fields before
accepting a frame. The frame commit count identifies a committed transaction;
frames without a valid commit marker must be reported as uncommitted or
unallocated recovery evidence, not promoted to an allocated record.

### Output

Emit `AcquisitionManifest` with the existing file, SQLite, WAL, journal,
freelist, anomaly, and signing fields. Add:

| Field | Meaning |
|---|---|
| `extracted_records[]` | message or application artifact records |
| `source_tag` | `allocated`, `deleted`, or `unallocated` |
| `acquisition_sha256` | digest of the acquisition image or source |
| `case_audit_log[]` | ordered case, operator, and action audit records |

Deleted and unallocated records must retain a source tag. A record must not
be promoted to allocated status solely because it was recovered from a
deleted row or unallocated page.

## 4. Partition recovery

### Inputs

Use a `PartitionRecoveryOptions` object with:

| Field | Type | Meaning |
|---|---|---|
| `partition_table_format` | enum | `MBR` or `GPT` |
| `lba_start`, `lba_end` | integer | candidate partition bounds |
| `sector_count` | integer | source sector count |
| `backup_gpt_header_location` | integer | backup GPT header LBA |
| `alignment_rules` | object | minimum alignment and boundary rules |
| `dry_run` | boolean | generate a diff without writing |

The source image must be opened read-only. A write is allowed only after a
candidate table passes validation and `dry_run` is false.

The partition-table parser uses the following structure catalog:

| Structure | Signature / offset | Key fields to parse first | Safe mode default |
|---|---|---|---|
| MBR | Offset 510 (`0x1FE`): `55AA` | Four primary slots at offsets 446..509: CHS, type, LBA start, sector count | Read-only / diff only |
| Protective MBR | LBA 0, partition type `0xEE` | Confirms GPT presence before scanning LBA 1 | Read-only / diff only |
| GPT header | LBA 1, offset 0: `4546492050415254` (`EFI PART`) | Revision, header CRC32, current/backup LBA, entry count, partition-array CRC32 | Read-only / diff only |

The parser must follow this order:

1. Read the MBR at LBA 0 and validate the `55AA` signature.
2. Parse the four primary slots and validate their bounds and sector counts.
3. If a partition slot has type `0xEE`, treat it as a protective MBR and
   validate the GPT header at LBA 1 before scanning GPT entries.
4. Validate the GPT header signature, revision, header CRC32, current/backup
   LBAs, entry count, and partition-array CRC32.
5. Generate a candidate table diff only after all required checks pass.

The parser must not infer GPT from a protective-MBR type alone. A GPT header
with an invalid CRC32 or inconsistent current/backup LBA is rejected. The
safe-mode default is read-only/diff-only; writing requires an explicit
non-dry-run request and a valid pre-write backup.

### Output

Emit `PartitionRecoveryManifest`:

| Field | Meaning |
|---|---|
| `candidate_table_diff[]` | before/after partition table entries |
| `dry_run` | whether the candidate was generated without a write |
| `pre_write_sector_backup` | path and SHA-256 of the backed-up sectors |
| `post_write_sector_backup` | path and SHA-256 after a successful write |
| `write_status` | `not_written`, `written`, or `failed` |

The pre-write backup is mandatory for a write. The post-write backup is
mandatory when the write completes. A failed write must retain the failure
reason and the pre-write backup path.

## 5. Backup and restore

### Inputs

Use a `BackupRestoreOptions` object with:

| Field | Type | Meaning |
|---|---|---|
| `snapshot_schedule` | object | cron or interval schedule |
| `retention_policy` | object | count and age limits |
| `archive_output_dir` | path | existing `ArchiveOutputDir` |
| `deduplication_chunking` | object | chunk size and deduplication policy |
| `aes256gcm_key` | 32-byte key | existing `AES256GCMKey` |
| `restore_target` | path | destination path |
| `overwrite_policy` | enum | `reject`, `replace`, or `merge` |

The key is injected at runtime and must not be serialized. The restore target
must be validated before a write. `overwrite_policy=reject` is the default.

### Output

Emit `BackupRestoreManifest`:

| Field | Meaning |
|---|---|
| `snapshot_id` | unique snapshot identifier |
| `merkle_manifest` | root and per-chunk Merkle records |
| `chunk_manifest` | chunk IDs, offsets, lengths, and digests |
| `encryption_nonce` | nonce used for the snapshot |
| `aad_metadata` | authenticated additional-data metadata |
| `verification_report` | digest, Merkle, and decryption verification results |

The nonce must be unique per encryption operation. AAD metadata must be
authenticated and must not contain the encryption key.

## Validation and failure behavior

The caller receives a structured error with:

- `code`: stable machine-readable identifier;
- `field`: request field that failed validation;
- `message`: safe human-readable explanation;
- `retryable`: whether a caller may retry;
- `cause`: optional internal cause that is omitted from external logs.

No workflow may:

- modify a source image or disk;
- overwrite an existing evidence directory;
- silently truncate a recovered file;
- accept an invalid sector, LBA, or alignment;
- emit a success status when a required hash or backup is missing;
- include a secret key or authentication token in an output manifest.

## Implementation sequence

1. Add typed per-job options and request validation.
2. Reuse `CarveOptions`, `CarveResult`, `AcquisitionManifest`, and existing
   forensic contexts where their fields are compatible.
3. Add JSON schemas and golden tests for every manifest.
4. Implement data recovery and partition recovery as read-only workflows first.
5. Implement backup and restore with dry-run and reject-overwrite defaults.
6. Add end-to-end evidence tests for hash, provenance, audit, and failure cases.

The first implementation milestone should prove the contracts with in-memory
and fixture-based tests before adding platform-specific filesystem parsers.

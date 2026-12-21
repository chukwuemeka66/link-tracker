# Link Tracker

A standalone Go package for creating tracking links and recording click requests.

## Usage

```go
token, err := CreateTrackingLink("https://example.org/destination")
```

Run the tests with:

```sh
go test ./...
```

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

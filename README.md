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

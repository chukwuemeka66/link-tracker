#!/bin/sh

set -eu

INPUT_DIR=/input
OUTPUT_DIR=/output
WORK_DIR=/tmp/sqlite-inspection
MANIFEST="$INPUT_DIR/acquisition.json"

fail() {
	printf 'inspection error: %s\n' "$*" >&2
	exit 1
}

[ -d "$INPUT_DIR" ] || fail "input directory is missing"
[ -d "$OUTPUT_DIR" ] || fail "output directory is missing"
[ -f "$MANIFEST" ] || fail "acquisition.json is missing"

jq -e '
	(.format == "android-sqlite") and
	(.files | length > 0) and
	([.files[].name] | length == (unique | length)) and
	(.files | all(.kind == "database" or .kind == "wal" or .kind == "shm")) and
	([.files[] | select(.kind == "database")] | length == 1)
' "$MANIFEST" >/dev/null || fail "invalid acquisition manifest"

DATABASE_NAME=$(jq -er '
	.files
	| map(select(.kind == "database"))
	| .[0].name
' "$MANIFEST")

case "$DATABASE_NAME" in
	*/*|*\\*) fail "database name must be a basename" ;;
esac

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"

jq -r '.files[].name' "$MANIFEST" | while IFS= read -r name; do
	case "$name" in
		*/*|*\\*|acquisition.json) fail "unsafe archive file name: $name" ;;
	esac

	source_file="$INPUT_DIR/$name"
	[ -f "$source_file" ] || fail "manifest file is missing: $name"

	expected_size=$(jq -er --arg name "$name" '
		.files[] | select(.name == $name) | .size
	' "$MANIFEST")
	actual_size=$(stat -c '%s' "$source_file")
	[ "$actual_size" = "$expected_size" ] ||
		fail "size mismatch for $name"

	expected_hash=$(jq -er --arg name "$name" '
		.files[] | select(.name == $name) | .sha256
	' "$MANIFEST")
	actual_hash=$(sha256sum "$source_file" | awk '{print $1}')
	[ "$actual_hash" = "$expected_hash" ] ||
		fail "SHA-256 mismatch for $name"
done

DATABASE_HASH=$(jq -er --arg name "$DATABASE_NAME" '
	.files[] | select(.name == $name) | .sha256
' "$MANIFEST")
DATABASE_SIZE=$(jq -er --arg name "$DATABASE_NAME" '
	.files[] | select(.name == $name) | .size
' "$MANIFEST")

cp "$INPUT_DIR/$DATABASE_NAME" "$WORK_DIR/database.db"

WAL_NAME=$(jq -er '
	.files
	| map(select(.kind == "wal"))
	| if length == 0 then "" elif length == 1 then .[0].name else error("multiple WAL files") end
' "$MANIFEST")
SHM_NAME=$(jq -er '
	.files
	| map(select(.kind == "shm"))
	| if length == 0 then "" elif length == 1 then .[0].name else error("multiple SHM files") end
' "$MANIFEST")

if [ -n "$WAL_NAME" ]; then
	cp "$INPUT_DIR/$WAL_NAME" "$WORK_DIR/database.db-wal"
fi
if [ -n "$SHM_NAME" ]; then
	cp "$INPUT_DIR/$SHM_NAME" "$WORK_DIR/database.db-shm"
fi

WORK_DATABASE="$WORK_DIR/database.db"

INTEGRITY_JSON=$(sqlite3 -readonly -json "$WORK_DATABASE" \
	"PRAGMA query_only=ON; PRAGMA integrity_check;")
SCHEMA_JSON=$(sqlite3 -readonly -json "$WORK_DATABASE" \
	"PRAGMA query_only=ON; SELECT type,name,tbl_name,sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type,name;")
JOURNAL_MODE_JSON=$(sqlite3 -readonly -json "$WORK_DATABASE" \
	"PRAGMA query_only=ON; PRAGMA journal_mode;")

WAL_PRESENT=false
WAL_SIZE=0
WAL_HASH=""
WAL_HEADER=""
if [ -n "$WAL_NAME" ]; then
	WAL_PRESENT=true
	WAL_SIZE=$(jq -er --arg name "$WAL_NAME" '
		.files[] | select(.name == $name) | .size
	' "$MANIFEST")
	WAL_HASH=$(jq -er --arg name "$WAL_NAME" '
		.files[] | select(.name == $name) | .sha256
	' "$MANIFEST")
	WAL_HEADER=$(od -An -v -tx1 -N32 "$WORK_DIR/database.db-wal" | tr -d ' \n')
fi

SHM_PRESENT=false
SHM_SIZE=0
SHM_HASH=""
if [ -n "$SHM_NAME" ]; then
	SHM_PRESENT=true
	SHM_SIZE=$(jq -er --arg name "$SHM_NAME" '
		.files[] | select(.name == $name) | .size
	' "$MANIFEST")
	SHM_HASH=$(jq -er --arg name "$SHM_NAME" '
		.files[] | select(.name == $name) | .sha256
	' "$MANIFEST")
fi

FORMAT=$(jq -r '.format' "$MANIFEST")
SCHEMA_VERSION=$(jq -r '.schema_version // "1.0"' "$MANIFEST")
ACQUIRED_AT=$(jq -r '.acquired_at' "$MANIFEST")
SOURCE=$(jq -r '.source' "$MANIFEST")
SOURCE_PROVENANCE=$(jq -c '.source_provenance // {}' "$MANIFEST")
STORAGE_CRYPTO_CONTEXT=$(jq -c '.storage_crypto_context // {}' "$MANIFEST")
CARVING_RECOVERY=$(jq -c '.carving_recovery // {}' "$MANIFEST")
REDACTION_FLAGS=$(jq -c '.redaction_flags // []' "$MANIFEST")

jq -n \
	--arg format "$FORMAT" \
	--arg schema_version "$SCHEMA_VERSION" \
	--arg acquired_at "$ACQUIRED_AT" \
	--arg source "$SOURCE" \
	--argjson source_provenance "$SOURCE_PROVENANCE" \
	--argjson storage_crypto_context "$STORAGE_CRYPTO_CONTEXT" \
	--argjson carving_recovery "$CARVING_RECOVERY" \
	--argjson redaction_flags "$REDACTION_FLAGS" \
	--arg database "$DATABASE_NAME" \
	--arg database_hash "$DATABASE_HASH" \
	--argjson database_size "$DATABASE_SIZE" \
	--argjson integrity "$INTEGRITY_JSON" \
	--argjson schema "$SCHEMA_JSON" \
	--argjson journal_mode "$JOURNAL_MODE_JSON" \
	--argjson wal_present "$WAL_PRESENT" \
	--argjson wal_size "$WAL_SIZE" \
	--arg wal_hash "$WAL_HASH" \
	--arg wal_header "$WAL_HEADER" \
	--argjson shm_present "$SHM_PRESENT" \
	--argjson shm_size "$SHM_SIZE" \
	--arg shm_hash "$SHM_HASH" \
	'{
		format: $format,
		schema_version: $schema_version,
		acquired_at: $acquired_at,
		source: $source,
		source_provenance: $source_provenance,
		storage_crypto_context: $storage_crypto_context,
		carving_recovery: $carving_recovery,
		redaction_flags: $redaction_flags,
		database: {
			name: $database,
			size: $database_size,
			sha256: $database_hash
		},
		sqlite: {
			integrity_check: $integrity,
			schema: $schema,
			journal_mode: $journal_mode
		},
		wal: {
			present: $wal_present,
			size: $wal_size,
			sha256: $wal_hash,
			header_hex: $wal_header
		},
		shm: {
			present: $shm_present,
			size: $shm_size,
			sha256: $shm_hash
		}
	}' >"$OUTPUT_DIR/inspection.json.tmp"

mv "$OUTPUT_DIR/inspection.json.tmp" "$OUTPUT_DIR/inspection.json"

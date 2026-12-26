package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type sqliteFixtureGroundTruth struct {
	SchemaVersion string `json:"schema_version"`
	Fixtures      map[string]struct {
		JournalMode           string            `json:"journal_mode"`
		Database              string            `json:"database"`
		Sidecars              []string          `json:"sidecars"`
		PageSize              int               `json:"page_size"`
		RollbackJournalStatus string            `json:"rollback_journal_status"`
		JournalRecords        []json.RawMessage `json:"journal_records"`
		WALFrames             []json.RawMessage `json:"wal_frames"`
		KnownDeletedRows      []struct {
			ID   int    `json:"id"`
			Body string `json:"body"`
		} `json:"known_deleted_rows"`
		ExpectedVisibleRows []struct {
			ID   int    `json:"id"`
			Body string `json:"body"`
		} `json:"expected_visible_rows"`
		ExpectedRecoveredRows []struct {
			ID   int    `json:"id"`
			Body string `json:"body"`
		} `json:"expected_recovered_rows"`
		PayloadOccurrences []struct {
			File   string `json:"file"`
			Offset int    `json:"offset"`
			Length int    `json:"length"`
		} `json:"payload_occurrences"`
	} `json:"fixtures"`
}

func TestGenerateControlledSQLiteFixtures(t *testing.T) {
	python, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python is required for controlled SQLite fixture generation")
	}

	generator := filepath.Join("scripts", "generate-sqlite-fixtures.py")
	output := filepath.Join(t.TempDir(), "fixtures")
	command := exec.Command(python, generator, "--output", output)
	if commandOutput, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generate fixtures: %v\n%s", err, commandOutput)
	}

	groundTruthBytes, err := os.ReadFile(filepath.Join(output, "ground-truth.json"))
	if err != nil {
		t.Fatalf("read ground truth: %v", err)
	}
	var groundTruth sqliteFixtureGroundTruth
	if err := json.Unmarshal(groundTruthBytes, &groundTruth); err != nil {
		t.Fatalf("decode ground truth: %v", err)
	}
	if groundTruth.SchemaVersion != "1.0" {
		t.Fatalf("schema version = %q", groundTruth.SchemaVersion)
	}

	deleteFixture := groundTruth.Fixtures["delete-journal"]
	if deleteFixture.JournalMode != "DELETE" ||
		deleteFixture.RollbackJournalStatus != "DELETE" ||
		deleteFixture.Database != "delete.db" ||
		len(deleteFixture.Sidecars) != 1 ||
		deleteFixture.Sidecars[0] != "delete.db-journal" ||
		deleteFixture.PageSize != 4096 ||
		len(deleteFixture.JournalRecords) == 0 ||
		!fixtureRowsMatch(deleteFixture.KnownDeletedRows, 2, "DELETED-ROW-CONTROLLED-FIXTURE") ||
		!fixtureRowsMatch(deleteFixture.ExpectedVisibleRows, 1, "KEEP-ROW-CONTROLLED-FIXTURE") ||
		!fixtureRowsMatch(deleteFixture.ExpectedRecoveredRows, 2, "DELETED-ROW-CONTROLLED-FIXTURE") {
		t.Fatalf("DELETE fixture ground truth = %+v", deleteFixture)
	}
	if !fixturePayloadOccurrence(
		t,
		output,
		deleteFixture.PayloadOccurrences,
		"delete.db-journal",
		"DELETED-ROW-CONTROLLED-FIXTURE",
	) {
		t.Fatalf("DELETE fixture has no journal payload occurrence: %+v", deleteFixture.PayloadOccurrences)
	}

	walFixture := groundTruth.Fixtures["wal"]
	if walFixture.JournalMode != "WAL" ||
		walFixture.Database != "wal.db" ||
		len(walFixture.Sidecars) != 2 ||
		walFixture.Sidecars[0] != "wal.db-wal" ||
		walFixture.Sidecars[1] != "wal.db-shm" ||
		walFixture.PageSize != 4096 ||
		len(walFixture.WALFrames) == 0 ||
		!fixtureRowsMatch(walFixture.KnownDeletedRows, 2, "DELETED-ROW-CONTROLLED-FIXTURE") ||
		!fixtureRowsMatch(walFixture.ExpectedVisibleRows, 1, "KEEP-ROW-CONTROLLED-FIXTURE") ||
		!fixtureRowsMatch(walFixture.ExpectedRecoveredRows, 2, "DELETED-ROW-CONTROLLED-FIXTURE") {
		t.Fatalf("WAL fixture ground truth = %+v", walFixture)
	}
	if !fixturePayloadOccurrence(
		t,
		output,
		walFixture.PayloadOccurrences,
		"wal.db-wal",
		"DELETED-ROW-CONTROLLED-FIXTURE",
	) {
		t.Fatalf("WAL fixture has no WAL payload occurrence: %+v", walFixture.PayloadOccurrences)
	}

	secondOutput := filepath.Join(t.TempDir(), "fixtures")
	secondCommand := exec.Command(python, generator, "--output", secondOutput)
	if commandOutput, err := secondCommand.CombinedOutput(); err != nil {
		t.Fatalf("generate second fixture set: %v\n%s", err, commandOutput)
	}
	secondGroundTruth, err := os.ReadFile(filepath.Join(secondOutput, "ground-truth.json"))
	if err != nil {
		t.Fatalf("read second ground truth: %v", err)
	}
	if string(secondGroundTruth) != string(groundTruthBytes) {
		t.Fatal("ground truth differs across deterministic fixture generation")
	}
}

func fixturePayloadOccurrence(
	t *testing.T,
	output string,
	occurrences []struct {
		File   string `json:"file"`
		Offset int    `json:"offset"`
		Length int    `json:"length"`
	},
	expectedFile string,
	expectedPayload string,
) bool {
	t.Helper()
	for _, occurrence := range occurrences {
		if occurrence.File != expectedFile || occurrence.Offset < 0 || occurrence.Length <= 0 {
			continue
		}
		data, err := os.ReadFile(filepath.Join(output, occurrence.File))
		if err != nil {
			t.Fatalf("read occurrence file %s: %v", occurrence.File, err)
		}
		if occurrence.Offset+occurrence.Length <= len(data) &&
			string(data[occurrence.Offset:occurrence.Offset+occurrence.Length]) == expectedPayload {
			return true
		}
	}
	return false
}

func fixtureRowsMatch(rows []struct {
	ID   int    `json:"id"`
	Body string `json:"body"`
}, expectedID int, expectedBody string) bool {
	return len(rows) == 1 && rows[0].ID == expectedID && rows[0].Body == expectedBody
}

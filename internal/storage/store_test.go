package storage

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rkokhan/codex-paperclip/internal/model"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	return New(filepath.Join(t.TempDir(), "paperclip.db"))
}

func validInput(workspace string) model.RecordInput {
	return model.RecordInput{Workspace: workspace, Category: "Tool Missing", ProblemKey: "rg-not-found", Summary: "ripgrep missing", Expected: "rg is available", Actual: "command not found"}
}

func TestFingerprintNormalization(t *testing.T) {
	a := Fingerprint("/Repo/Example/", " Tool  Missing ", "RG-NOT-FOUND")
	b := Fingerprint("/repo/example", "tool missing", "rg-not-found")
	if a != b {
		t.Fatalf("fingerprints differ: %s != %s", a, b)
	}
}

func TestRecordDeduplicateResolveAndReopen(t *testing.T) {
	s := testStore(t)
	now := time.Date(2026, 7, 10, 10, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	first, created, err := s.Record(validInput("/repo/a"))
	if err != nil || !created {
		t.Fatalf("first record: created=%v err=%v", created, err)
	}
	now = now.Add(time.Hour)
	second, created, err := s.Record(validInput("/REPO/A/"))
	if err != nil || created || second.ID != first.ID || second.Occurrences != 2 {
		t.Fatalf("dedup: %#v created=%v err=%v", second, created, err)
	}
	resolved, err := s.Resolve(first.ID, "installed rg")
	if err != nil || !resolved.Resolved {
		t.Fatalf("resolve: %#v %v", resolved, err)
	}
	now = now.Add(time.Hour)
	reopened, created, err := s.Record(validInput("/repo/a"))
	if err != nil || created || reopened.Resolved || reopened.Occurrences != 3 {
		t.Fatalf("reopen: %#v created=%v err=%v", reopened, created, err)
	}
}

func TestCurrentRepositoryGrouping(t *testing.T) {
	s := testStore(t)
	for _, repo := range []string{"/repo/b", "/repo/a", "/repo/a"} {
		input := validInput(repo)
		input.ProblemKey = fmt.Sprintf("key-%d", time.Now().UnixNano())
		if _, _, err := s.Record(input); err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.Current("/repo/a")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("got %d items, want 2", len(items))
	}
	for _, item := range items {
		if Normalize(item.Workspace) != "/repo/a" {
			t.Fatalf("unexpected workspace %q", item.Workspace)
		}
	}
}

func TestTodayUsesLocalDayAndOccurrenceHistory(t *testing.T) {
	s := testStore(t)
	loc := time.FixedZone("EEST", 3*60*60)
	clock := time.Date(2026, 7, 9, 20, 30, 0, 0, time.UTC) // 23:30 local, previous day.
	s.Now = func() time.Time { return clock }
	if _, _, err := s.Record(validInput("/repo/a")); err != nil {
		t.Fatal(err)
	}
	clock = time.Date(2026, 7, 9, 21, 30, 0, 0, time.UTC) // 00:30 local, today.
	if _, _, err := s.Record(validInput("/repo/a")); err != nil {
		t.Fatal(err)
	}
	result, err := s.Today("", clock, loc)
	if err != nil {
		t.Fatal(err)
	}
	if result.Date != "2026-07-10" || result.IncidentCount != 1 || len(result.IncidentEvents) != 1 {
		t.Fatalf("unexpected today result: %#v", result)
	}
}

func TestRawSignalRetention(t *testing.T) {
	s := testStore(t)
	clock := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return clock }
	old, err := s.RecordSignal("/repo", "Bash", "missing tool", "exit 127")
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(31 * 24 * time.Hour)
	if _, err := s.Today("", clock, time.UTC); err != nil {
		t.Fatal(err)
	}
	newSignal, err := s.RecordSignal("/repo", "Bash", "missing tool", "exit 127")
	if err != nil {
		t.Fatal(err)
	}
	if old.ID == newSignal.ID {
		t.Fatalf("expired signal %s was reused", old.ID)
	}
}

func TestTodayCountsOnlyLocalDaySignalOccurrences(t *testing.T) {
	s := testStore(t)
	loc := time.FixedZone("EEST", 3*60*60)
	clock := time.Date(2026, 7, 9, 20, 30, 0, 0, time.UTC)
	s.Now = func() time.Time { return clock }
	if _, err := s.RecordSignal("/repo", "Bash", "missing tool", "exit 127"); err != nil {
		t.Fatal(err)
	}
	clock = time.Date(2026, 7, 9, 21, 30, 0, 0, time.UTC)
	if _, err := s.RecordSignal("/repo", "Bash", "missing tool", "exit 127"); err != nil {
		t.Fatal(err)
	}
	result, err := s.Today("", clock, loc)
	if err != nil {
		t.Fatal(err)
	}
	if result.RawSignalCount != 1 || len(result.UntriagedSignals) != 1 || result.UntriagedSignals[0].Occurrences != 1 {
		t.Fatalf("unexpected signal count: %#v", result)
	}
}

func TestPromotedSignalIsRetained(t *testing.T) {
	s := testStore(t)
	clock := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return clock }
	signal, err := s.RecordSignal("/repo", "Bash", "missing tool", "exit 127")
	if err != nil {
		t.Fatal(err)
	}
	input := validInput("/repo")
	input.RawSignal = signal.ID
	incident, _, err := s.Record(input)
	if err != nil || len(incident.RawSignalIDs) != 1 {
		t.Fatalf("promotion: %#v %v", incident, err)
	}
	clock = clock.Add(31 * 24 * time.Hour)
	result, err := s.Today("", clock, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if result.RawSignalCount != 0 {
		t.Fatalf("promoted signals must not be untriaged: %#v", result)
	}
}

func TestRecordRejectsUnknownSignal(t *testing.T) {
	s := testStore(t)
	input := validInput("/repo")
	input.RawSignal = "sig_missing"
	if _, _, err := s.Record(input); err == nil {
		t.Fatal("expected unknown signal error")
	}
	items, err := s.Current("/repo")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("failed transaction retained incident: %#v", items)
	}
}

func TestConcurrentBoltAccessDeduplicates(t *testing.T) {
	s := testStore(t)
	const workers = 20
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := s.Record(validInput("/repo/concurrent"))
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.Current("/repo/concurrent")
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Occurrences != workers {
		t.Fatalf("unexpected concurrent result: %#v", items)
	}
}

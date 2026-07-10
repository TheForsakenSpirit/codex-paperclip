package storage

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rkokhan/codex-paperclip/internal/model"
	"github.com/rkokhan/codex-paperclip/internal/sanitize"
	bolt "go.etcd.io/bbolt"
)

var (
	incidentsBucket = []byte("incidents")
	dedupBucket     = []byte("incident-dedup")
	signalsBucket   = []byte("signals")
	signalDedup     = []byte("signal-dedup")
)

const rawRetention = 30 * 24 * time.Hour

type Store struct {
	Path    string
	Timeout time.Duration
	Now     func() time.Time
}

func DefaultDataDir() (string, error) {
	if override := os.Getenv("PAPERCLIP_DATA_DIR"); override != "" {
		return filepath.Clean(override), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "codex-paperclip"), nil
	case "windows":
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "codex-paperclip"), nil
		}
		return filepath.Join(home, "AppData", "Local", "codex-paperclip"), nil
	default:
		if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
			return filepath.Join(xdg, "codex-paperclip"), nil
		}
		return filepath.Join(home, ".local", "share", "codex-paperclip"), nil
	}
}

func Default() (*Store, error) {
	dir, err := DefaultDataDir()
	if err != nil {
		return nil, err
	}
	return &Store{Path: filepath.Join(dir, "paperclip.db"), Timeout: 3 * time.Second, Now: time.Now}, nil
}

func New(path string) *Store {
	return &Store{Path: path, Timeout: 3 * time.Second, Now: time.Now}
}

func Normalize(value string) string {
	value = filepath.ToSlash(filepath.Clean(strings.TrimSpace(value)))
	value = strings.ToLower(strings.Join(strings.Fields(value), " "))
	if value == "." {
		return ""
	}
	return value
}

func Fingerprint(workspace, category, problemKey string) string {
	sum := sha256.Sum256([]byte(Normalize(workspace) + "\x00" + Normalize(category) + "\x00" + Normalize(problemKey)))
	return hex.EncodeToString(sum[:])
}

func SignalFingerprint(workspace, toolName, summary string) string {
	sum := sha256.Sum256([]byte(Normalize(workspace) + "\x00" + Normalize(toolName) + "\x00" + Normalize(summary)))
	return hex.EncodeToString(sum[:])
}

func newID(prefix string) (string, error) {
	buf := make([]byte, 10)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}

func (s *Store) withDB(write bool, fn func(*bolt.Tx) error) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	db, err := bolt.Open(s.Path, 0o600, &bolt.Options{Timeout: timeout})
	if err != nil {
		return err
	}
	defer db.Close()
	if write {
		return db.Update(fn)
	}
	return db.View(fn)
}

func ensureBuckets(tx *bolt.Tx) error {
	for _, name := range [][]byte{incidentsBucket, dedupBucket, signalsBucket, signalDedup} {
		if _, err := tx.CreateBucketIfNotExists(name); err != nil {
			return err
		}
	}
	return nil
}

func putJSON(bucket *bolt.Bucket, key string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return bucket.Put([]byte(key), data)
}

func (s *Store) Record(input model.RecordInput) (model.Incident, bool, error) {
	input.Workspace = sanitize.Field(input.Workspace, 500)
	input.Category = sanitize.Field(input.Category, 80)
	input.ProblemKey = sanitize.Field(input.ProblemKey, 200)
	input.Summary = sanitize.Field(input.Summary, 300)
	input.Expected = sanitize.Field(input.Expected, 600)
	input.Actual = sanitize.Field(input.Actual, 600)
	input.Workaround = sanitize.Field(input.Workaround, 600)
	input.Evidence = sanitize.Field(input.Evidence, 800)
	if input.Workspace == "" || input.Category == "" || input.ProblemKey == "" || input.Summary == "" || input.Expected == "" || input.Actual == "" {
		return model.Incident{}, false, errors.New("workspace, category, problem_key, summary, expected, and actual are required")
	}
	fingerprint := Fingerprint(input.Workspace, input.Category, input.ProblemKey)
	now := s.Now().UTC()
	var incident model.Incident
	created := false
	err := s.withDB(true, func(tx *bolt.Tx) error {
		if err := ensureBuckets(tx); err != nil {
			return err
		}
		ib, db := tx.Bucket(incidentsBucket), tx.Bucket(dedupBucket)
		if existingID := db.Get([]byte(fingerprint)); existingID != nil {
			if err := json.Unmarshal(ib.Get(existingID), &incident); err != nil {
				return err
			}
			incident.Occurrences++
			incident.ObservedAt = append(incident.ObservedAt, now)
			incident.LastSeen = now
			incident.Summary, incident.Expected, incident.Actual = input.Summary, input.Expected, input.Actual
			if input.Workaround != "" {
				incident.Workaround = input.Workaround
			}
			if input.Evidence != "" {
				incident.Evidence = input.Evidence
			}
			if incident.Resolved {
				incident.Resolved = false
				incident.ResolvedAt = nil
				incident.Resolution = ""
			}
		} else {
			id, err := newID("inc")
			if err != nil {
				return err
			}
			created = true
			incident = model.Incident{ID: id, Fingerprint: fingerprint, Workspace: input.Workspace, Category: input.Category, ProblemKey: input.ProblemKey, Summary: input.Summary, Expected: input.Expected, Actual: input.Actual, Workaround: input.Workaround, Evidence: input.Evidence, Occurrences: 1, ObservedAt: []time.Time{now}, FirstSeen: now, LastSeen: now}
			if err := db.Put([]byte(fingerprint), []byte(id)); err != nil {
				return err
			}
		}
		if input.RawSignal != "" {
			raw := tx.Bucket(signalsBucket).Get([]byte(input.RawSignal))
			if raw == nil {
				return fmt.Errorf("raw signal %q not found", input.RawSignal)
			}
			var signal model.RawSignal
			if err := json.Unmarshal(raw, &signal); err != nil {
				return err
			}
			if signal.PromotedTo != "" && signal.PromotedTo != incident.ID {
				return fmt.Errorf("raw signal %q already promoted to %s", signal.ID, signal.PromotedTo)
			}
			signal.PromotedTo = incident.ID
			if err := putJSON(tx.Bucket(signalsBucket), signal.ID, signal); err != nil {
				return err
			}
			if !contains(incident.RawSignalIDs, signal.ID) {
				incident.RawSignalIDs = append(incident.RawSignalIDs, signal.ID)
			}
		}
		return putJSON(ib, incident.ID, incident)
	})
	return incident, created, err
}

func contains(items []string, value string) bool {
	for _, item := range items {
		if item == value {
			return true
		}
	}
	return false
}

func (s *Store) Resolve(id, note string) (model.Incident, error) {
	now := s.Now().UTC()
	var incident model.Incident
	err := s.withDB(true, func(tx *bolt.Tx) error {
		if err := ensureBuckets(tx); err != nil {
			return err
		}
		data := tx.Bucket(incidentsBucket).Get([]byte(id))
		if data == nil {
			return fmt.Errorf("incident %q not found", id)
		}
		if err := json.Unmarshal(data, &incident); err != nil {
			return err
		}
		incident.Resolved, incident.ResolvedAt, incident.Resolution = true, &now, sanitize.Field(note, 600)
		return putJSON(tx.Bucket(incidentsBucket), incident.ID, incident)
	})
	return incident, err
}

func (s *Store) Current(workspace string) ([]model.Incident, error) {
	filter := Normalize(workspace)
	out := []model.Incident{}
	err := s.withDB(false, func(tx *bolt.Tx) error {
		bucket := tx.Bucket(incidentsBucket)
		if bucket == nil {
			return nil
		}
		return bucket.ForEach(func(_, value []byte) error {
			var item model.Incident
			if err := json.Unmarshal(value, &item); err != nil {
				return err
			}
			if !item.Resolved && (filter == "" || Normalize(item.Workspace) == filter) {
				out = append(out, item)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		if Normalize(out[i].Workspace) != Normalize(out[j].Workspace) {
			return Normalize(out[i].Workspace) < Normalize(out[j].Workspace)
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out, err
}

func (s *Store) RecordSignal(workspace, toolName, summary, snippet string) (model.RawSignal, error) {
	workspace, toolName = sanitize.Field(workspace, 500), sanitize.Field(toolName, 200)
	summary, snippet = sanitize.Field(summary, 300), sanitize.Text(snippet)
	if workspace == "" {
		workspace = "unknown"
	}
	if toolName == "" || summary == "" {
		return model.RawSignal{}, errors.New("tool name and summary are required")
	}
	fingerprint := SignalFingerprint(workspace, toolName, summary)
	now := s.Now().UTC()
	var signal model.RawSignal
	err := s.withDB(true, func(tx *bolt.Tx) error {
		if err := ensureBuckets(tx); err != nil {
			return err
		}
		if err := expireSignals(tx, now); err != nil {
			return err
		}
		sb, db := tx.Bucket(signalsBucket), tx.Bucket(signalDedup)
		if existingID := db.Get([]byte(fingerprint)); existingID != nil {
			if err := json.Unmarshal(sb.Get(existingID), &signal); err != nil {
				return err
			}
			if signal.PromotedTo == "" {
				signal.Occurrences++
				signal.ObservedAt = append(signal.ObservedAt, now)
				signal.LastSeen, signal.Snippet = now, snippet
				return putJSON(sb, signal.ID, signal)
			}
		}
		id, err := newID("sig")
		if err != nil {
			return err
		}
		signal = model.RawSignal{ID: id, Fingerprint: fingerprint, Workspace: workspace, ToolName: toolName, Summary: summary, Snippet: snippet, Occurrences: 1, ObservedAt: []time.Time{now}, FirstSeen: now, LastSeen: now}
		if err := db.Put([]byte(fingerprint), []byte(id)); err != nil {
			return err
		}
		return putJSON(sb, id, signal)
	})
	return signal, err
}

func expireSignals(tx *bolt.Tx, now time.Time) error {
	sb, db := tx.Bucket(signalsBucket), tx.Bucket(signalDedup)
	var expired []string
	if err := sb.ForEach(func(key, value []byte) error {
		var signal model.RawSignal
		if err := json.Unmarshal(value, &signal); err != nil {
			return err
		}
		if signal.PromotedTo == "" && now.Sub(signal.LastSeen) > rawRetention {
			expired = append(expired, string(key))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, id := range expired {
		var signal model.RawSignal
		if data := sb.Get([]byte(id)); data != nil {
			_ = json.Unmarshal(data, &signal)
		}
		if err := sb.Delete([]byte(id)); err != nil {
			return err
		}
		if signal.Fingerprint != "" && string(db.Get([]byte(signal.Fingerprint))) == id {
			if err := db.Delete([]byte(signal.Fingerprint)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) Today(workspace string, now time.Time, loc *time.Location) (model.TodayResult, error) {
	if loc == nil {
		loc = time.Local
	}
	localNow := now.In(loc)
	startLocal := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)
	endLocal := startLocal.AddDate(0, 0, 1)
	start, end := startLocal.UTC(), endLocal.UTC()
	filter := Normalize(workspace)
	result := model.TodayResult{Date: startLocal.Format("2006-01-02"), IncidentEvents: []model.Incident{}, UntriagedSignals: []model.SignalGroup{}}
	err := s.withDB(true, func(tx *bolt.Tx) error {
		if err := ensureBuckets(tx); err != nil {
			return err
		}
		if err := expireSignals(tx, now.UTC()); err != nil {
			return err
		}
		if err := tx.Bucket(incidentsBucket).ForEach(func(_, value []byte) error {
			var item model.Incident
			if err := json.Unmarshal(value, &item); err != nil {
				return err
			}
			if !item.LastSeen.Before(start) && item.LastSeen.Before(end) && (filter == "" || Normalize(item.Workspace) == filter) {
				result.IncidentEvents = append(result.IncidentEvents, item)
				for _, observed := range item.ObservedAt {
					if !observed.Before(start) && observed.Before(end) {
						result.IncidentCount++
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.Bucket(signalsBucket).ForEach(func(_, value []byte) error {
			var item model.RawSignal
			if err := json.Unmarshal(value, &item); err != nil {
				return err
			}
			if item.PromotedTo == "" && !item.LastSeen.Before(start) && item.LastSeen.Before(end) && (filter == "" || Normalize(item.Workspace) == filter) {
				dailyOccurrences := 0
				for _, observed := range item.ObservedAt {
					if !observed.Before(start) && observed.Before(end) {
						dailyOccurrences++
					}
				}
				result.UntriagedSignals = append(result.UntriagedSignals, model.SignalGroup{Workspace: item.Workspace, ToolName: item.ToolName, Fingerprint: item.Fingerprint, Summary: item.Summary, Occurrences: dailyOccurrences, LastSeen: item.LastSeen, SignalID: item.ID})
				result.RawSignalCount += dailyOccurrences
			}
			return nil
		})
	})
	sort.Slice(result.IncidentEvents, func(i, j int) bool { return result.IncidentEvents[i].LastSeen.After(result.IncidentEvents[j].LastSeen) })
	sort.Slice(result.UntriagedSignals, func(i, j int) bool {
		return result.UntriagedSignals[i].LastSeen.After(result.UntriagedSignals[j].LastSeen)
	})
	return result, err
}

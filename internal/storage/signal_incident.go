package storage

import (
	"encoding/json"
	"fmt"

	"github.com/rkokhan/codex-paperclip/internal/model"
	bolt "go.etcd.io/bbolt"
)

// IncidentForSignal reuses an existing promotion without changing its semantic
// key or reopening it. A grant request alone is not proof of a recurrence or fix.
func (s *Store) IncidentForSignal(id string) (*model.Incident, error) {
	var incident *model.Incident
	err := s.withDB(false, func(tx *bolt.Tx) error {
		bucket := tx.Bucket(signalsBucket)
		if bucket == nil {
			return fmt.Errorf("raw signal %q not found", id)
		}
		data := bucket.Get([]byte(id))
		if data == nil {
			return fmt.Errorf("raw signal %q not found", id)
		}
		var signal model.RawSignal
		if err := json.Unmarshal(data, &signal); err != nil {
			return err
		}
		if signal.PromotedTo == "" {
			return nil
		}
		bucket = tx.Bucket(incidentsBucket)
		if bucket == nil || bucket.Get([]byte(signal.PromotedTo)) == nil {
			return fmt.Errorf("promoted incident for raw signal %q not found", id)
		}
		incident = &model.Incident{}
		return json.Unmarshal(bucket.Get([]byte(signal.PromotedTo)), incident)
	})
	return incident, err
}

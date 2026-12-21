package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/postex"
)

type fakePrivEscFactStore struct {
	node       *db.Node
	err        error
	linkErr    error
	state      string
	kind       string
	payload    map[string]any
	linkedFrom int64
	linkedTo   int64
}

func (s *fakePrivEscFactStore) GetNode(int64) (*db.Node, error) { return s.node, s.err }
func (s *fakePrivEscFactStore) AddNode(kind string, payload map[string]any, _ int, state, _ string, _ []int64) (int64, error) {
	s.kind, s.state, s.payload = kind, state, payload
	return 42, s.err
}
func (s *fakePrivEscFactStore) Link(from int64, rel string, to int64) error {
	if rel != db.RelYields {
		return errors.New("unexpected edge")
	}
	s.linkedFrom, s.linkedTo = from, to
	return s.linkErr
}

func TestPostexPrivEscFactStateRawEvidenceAndIntentBinding(t *testing.T) {
	for _, state := range []string{"observed", "unconfirmed", "confirmed"} {
		t.Run(state, func(t *testing.T) {
			store := &fakePrivEscFactStore{node: &db.Node{ID: 7, Kind: db.KindIntent}}
			zero := 0
			fact := postex.PrivEscFact{TaskID: 1, Worker: "worker/intent-7", Target: "198.51.100.10", SessionID: "session", State: state, Action: postex.PrivEscExploit, Probe: "linux_sudo", PlanID: "mock-plan", RequestedCommand: "mock-elevate", Evidence: []postex.CommandEvidence{{Command: "id -u", Raw: "raw before: 1000", Output: "1000", Complete: true, ExitCode: &zero}, {Command: "mock-elevate", Raw: "raw command", Complete: true, ExitCode: &zero}, {Command: "id -u", Raw: "raw after: 0", Output: "0", Complete: true, ExitCode: &zero}}}
			id, err := persistPrivEscFact(store, fact)
			if err != nil || id != 42 {
				t.Fatal(id, err)
			}
			if store.kind != db.KindFact || store.state != state || store.linkedFrom != 7 || store.linkedTo != 42 {
				t.Fatal("fact state/intent ownership not preserved", store)
			}
			raw, _ := json.Marshal(store.payload)
			if !strings.Contains(string(raw), "raw before: 1000") || !strings.Contains(string(raw), "raw command") || !strings.Contains(string(raw), "raw after: 0") || store.payload["source_task_id"] != int64(1) {
				t.Fatal("task/raw evidence not preserved", string(raw))
			}
			if state == "unconfirmed" && store.payload["confidence"] != "inferred" {
				t.Fatal("unconfirmed elevated to observed confidence")
			}
		})
	}
}

func TestPostexPrivEscFactsRejectForeignIntentAndPersistenceErrors(t *testing.T) {
	for _, variant := range []string{"foreign", "wrong kind", "invalid owner", "bad state", "confirmed enumeration", "no identity evidence", "fabricated identity", "lookup error", "link error"} {
		t.Run(variant, func(t *testing.T) {
			store := &fakePrivEscFactStore{node: &db.Node{ID: 7, Kind: db.KindIntent}}
			fact := postex.PrivEscFact{TaskID: 1, Worker: "worker/intent-7", State: "observed", Action: postex.PrivEscEnum}
			switch variant {
			case "foreign":
				store.node = nil
			case "wrong kind":
				store.node.Kind = db.KindFact
			case "invalid owner":
				fact.Worker = "worker/intent-bad"
			case "bad state":
				fact.State = "success"
			case "confirmed enumeration":
				fact.State = "confirmed"
			case "no identity evidence":
				fact.State, fact.Action = "confirmed", postex.PrivEscExploit
			case "fabricated identity":
				fact.State, fact.Action = "confirmed", postex.PrivEscExploit
				fact.Probe, fact.PlanID, fact.RequestedCommand = "linux_sudo", "mock-plan", "mock-elevate"
				zero := 0
				fact.Evidence = []postex.CommandEvidence{{Command: "id -u", Output: "1000", Complete: true, ExitCode: &zero}, {Command: "mock-elevate", Complete: true, ExitCode: &zero}, {Command: "id -u", Output: "1000", Complete: true, ExitCode: &zero}}
			case "lookup error":
				store.err = errors.New("database unavailable")
			case "link error":
				store.linkErr = errors.New("database unavailable")
			}
			if _, err := persistPrivEscFact(store, fact); err == nil {
				t.Fatal("invalid/persistence error ignored")
			}
		})
	}
}

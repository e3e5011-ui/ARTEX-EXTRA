package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/postex"
)

func (m *Manager) recordPrivEscFact(ctx context.Context, fact postex.PrivEscFact) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if m.pg == nil || fact.TaskID <= 0 {
		return 0, errors.New("task fact database unavailable")
	}
	t, err := m.pg.GetTask(fact.TaskID)
	if err != nil || t == nil {
		return 0, errors.New("fact task not found")
	}
	return persistPrivEscFact(m.pg.Exploration(t.ExplorationID), fact)
}

type privEscFactStore interface {
	GetNode(int64) (*db.Node, error)
	AddNode(string, map[string]any, int, string, string, []int64) (int64, error)
	Link(int64, string, int64) error
}

// This host hook writes only facts in the task's own exploration. No finding,
// proof gate, retester or traffic-binding path is modified or bypassed.
func persistPrivEscFact(store privEscFactStore, fact postex.PrivEscFact) (int64, error) {
	if fact.State != "observed" && fact.State != "unconfirmed" && fact.State != "confirmed" {
		return 0, errors.New("invalid privilege fact state")
	}
	if fact.State == "confirmed" && !fact.VerifiedElevation() {
		return 0, errors.New("confirmed privilege fact requires host identity evidence")
	}
	intent := int64(0)
	if strings.HasPrefix(fact.Worker, "worker/intent-") {
		var err error
		intent, err = strconv.ParseInt(strings.TrimPrefix(fact.Worker, "worker/intent-"), 10, 64)
		if err != nil || intent <= 0 {
			return 0, errors.New("invalid fact intent owner")
		}
		node, err := store.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, errors.New("fact intent is not owned by this task")
		}
	}
	raw, err := json.Marshal(fact)
	if err != nil {
		return 0, err
	}
	confidence := "observed"
	if fact.State == "unconfirmed" {
		confidence = "inferred"
	}
	payload := map[string]any{"summary": fact.Summary(), "detail": fact.Reason, "evidence": string(raw), "confidence": confidence, "postex": fact, "target": fact.Target, "source_task_id": fact.TaskID}
	id, err := store.AddNode(db.KindFact, payload, 5, fact.State, fact.Worker, nil)
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		if err := store.Link(intent, db.RelYields, id); err != nil {
			return 0, err
		}
	}
	return id, nil
}

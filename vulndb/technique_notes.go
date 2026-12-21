package vulndb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	// ErrTechniqueNotFound means this technique has no curated method note.
	ErrTechniqueNotFound = errors.New("vulndb: technique note not found")
	// ErrTechniqueNotesUnavailable means the core-v1 DB lacks this optional extension.
	ErrTechniqueNotesUnavailable = errors.New("vulndb: technique notes extension unavailable")
	techniquePattern             = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// TechniqueMode describes a source-reported mode; it contains no execution command.
type TechniqueMode struct {
	Name        string `json:"name"`
	Summary     string `json:"summary"`
	Recommended bool   `json:"recommended"`
}

// TechniqueSource pins the upstream text used to curate the note. URLs are
// references present in that text, not claims of independent verification.
type TechniqueSource struct {
	File   string   `json:"file"`
	Bytes  int64    `json:"bytes"`
	SHA256 string   `json:"sha256"`
	URLs   []string `json:"urls"`
}

// TechniqueEvidence locates a field's source using inclusive, one-based lines.
// ExcerptSHA256 hashes those UTF-8 lines joined with LF and a final LF.
type TechniqueEvidence struct {
	Source        string `json:"source"`
	Section       string `json:"section"`
	LineStart     int    `json:"line_start"`
	LineEnd       int    `json:"line_end"`
	ExcerptSHA256 string `json:"excerpt_sha256"`
}

// TechniqueKnowledge is curated technique-level prose, separate from CVE
// knowledge. EDR and example outcomes retain source attribution and limitations.
type TechniqueKnowledge struct {
	TechniqueID, TechniqueName, Title string
	MechanismSummary, EDREvasion      string
	Modes                             []TechniqueMode
	Prerequisites, Example            string
	Limitations, MappingEvidence      string
	Sources                           []TechniqueSource
	FieldEvidence                     map[string][]TechniqueEvidence
	SourceFile                        string
	SourceRecord                      int
}

// TechniqueNote looks up a normalized MITRE technique ID. Core-v1 databases
// remain usable without this extension; only this method reports its absence.
func (db *DB) TechniqueNote(id string) (*TechniqueKnowledge, error) {
	return db.TechniqueNoteContext(context.Background(), id)
}

// TechniqueNoteContext is TechniqueNote with a caller-supplied context.
func (db *DB) TechniqueNoteContext(ctx context.Context, id string) (*TechniqueKnowledge, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !techniquePattern.MatchString(id) {
		return nil, fmt.Errorf("vulndb: invalid technique ID %q", id)
	}
	var present int
	if err := db.conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master
	 WHERE type='table' AND name='technique_notes'`).Scan(&present); err != nil {
		return nil, err
	}
	if present == 0 {
		return nil, ErrTechniqueNotesUnavailable
	}
	var note TechniqueKnowledge
	var modes, sources, evidence string
	err := db.conn.QueryRowContext(ctx, `SELECT n.technique_id,t.name,n.title,n.mechanism_summary,
	 n.edr_evasion,n.modes_json,n.prerequisites,n.example,n.limitations,n.mapping_evidence,
	 n.sources_json,n.field_evidence_json,n.source_file,n.source_record
	 FROM technique_notes n JOIN mitre_technique t ON t.id=n.technique_id
	 WHERE n.technique_id=?`, id).Scan(&note.TechniqueID, &note.TechniqueName,
		&note.Title, &note.MechanismSummary, &note.EDREvasion, &modes,
		&note.Prerequisites, &note.Example, &note.Limitations, &note.MappingEvidence,
		&sources, &evidence, &note.SourceFile, &note.SourceRecord)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTechniqueNotFound
	}
	if err != nil {
		return nil, err
	}
	for _, field := range []struct {
		name, raw string
		target    any
	}{{"modes", modes, &note.Modes}, {"sources", sources, &note.Sources},
		{"field evidence", evidence, &note.FieldEvidence}} {
		if err := json.Unmarshal([]byte(field.raw), field.target); err != nil {
			return nil, fmt.Errorf("vulndb: corrupt technique %s: %w", field.name, err)
		}
	}
	return &note, nil
}

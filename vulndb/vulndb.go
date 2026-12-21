// Package vulndb queries the optional, offline vulnerability database. Importing
// this package does not open a database or register anything with the server.
package vulndb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var (
	// ErrNotFound means no matching CVE exists in the requested table(s).
	ErrNotFound = errors.New("vulndb: CVE not found")
	cvePattern  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	cwePattern  = regexp.MustCompile(`^CWE-[0-9]+$`)
)

// DB owns a read-only SQLite connection pool. Close it when no longer needed.
type DB struct {
	conn                        *sql.DB
	lookupVuln, lookupKnowledge *sql.Stmt
}

// Vulnerability preserves all CSV fields; missing scores and CVE IDs are nil.
// References, Sources, and the other CSV list columns retain their source text.
type Vulnerability struct {
	ID, GHSAID, Title, Description       string
	CVEID                                *string
	Published, Modified                  string
	CVSSScore                            *float64
	CVSSSeverity, CVSSVersion            string
	VendorProduct, AffectedPackages, CWE string
	KEV                                  bool
	KEVDateAdded, KEVRansomware          string
	EPSS, EPSSPercentile                 *float64
	ExploitAvailable                     bool
	ExploitLinks, Sources, References    string
	SourceRow                            int
}

// Knowledge holds one complete retained assistant analysis and exact excerpts.
type Knowledge struct {
	CVEID, Analysis, AttackVector, Impact, Remediation string
	References                                         []string
	ConversationJSON, SourceFile                       string
	SourceLine, Completeness                           int
	FieldEvidenceJSON                                  string
}

// CVERecord can exist only in the CSV, only in master, or in both.
type CVERecord struct {
	CVEID         string
	Vulnerability *Vulnerability
	Knowledge     *Knowledge
}

// Filters applies inclusive bounds. Nil numeric/boolean bounds mean no filter.
// Published dates are ISO-8601 source strings (YYYY-MM-DD is also accepted).
// Knowledge switches keyword matching from vuln_fts to knowledge_fts.
type Filters struct {
	MinCVSS, MaxCVSS, MinEPSS *float64
	CWE                       string
	KEV                       *bool
	VendorProduct             string
	PublishedFrom             string
	PublishedTo               string
	Knowledge                 bool
	Limit, Offset             int
}

// MethodSource attributes each extracted method to its input record.
type MethodSource struct {
	SourceFile, Analysis, AttackVector, Impact, Remediation string
	References                                              []string
	SourceRecord                                            int
	FieldEvidenceJSON                                       string
}

// Mapping records a fully evidenced CVE -> CWE -> technique path.
type Mapping struct {
	CWE, TechniqueID, TechniqueName                 string
	CVESourceFile, CVEEvidence, TechniqueSourceFile string
	TechniqueEvidence                               string
	CVESourceRecord, TechniqueSourceRecord          int
}

// Method contains only input excerpts, never synthesized mitigation advice.
// Sources disambiguates generic, sometimes contradictory source recommendations.
type Method struct {
	CVEID, AttackVector, Impact, Remediation string
	References                               []string
	Sources                                  []MethodSource
	Mappings                                 []Mapping
}

// Statistics describes the published-date coverage and table cardinalities.
type Statistics struct {
	Vulnerabilities, DistinctCVEs, Knowledge, NonCVEs int64
	Techniques, Tactics, Groups, Guides, KEV          int64
	FirstPublished, LastPublished                     string
	PublishedYears                                    []int
}

// Open requires an existing, version-1 database and enforces mode=ro on every
// pooled connection. It never creates the path or uses immutable mode (which
// could ignore another process's WAL). No networking or global state is used.
func Open(path string) (*DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("vulndb: path: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("vulndb: open: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("vulndb: database path must be a regular file")
	}
	// A Windows drive path ("C:\...") is not URL-absolute: feeding it as a Path makes
	// url.URL emit file://C:%5C..., so the path lands in the authority and SQLite
	// rejects the URI. Prefixing a slash yields file:///C:/... (which SQLite maps back
	// to the drive path) while leaving POSIX paths untouched.
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	u := url.URL{Scheme: "file", Path: p}
	u.RawQuery = url.Values{"mode": {"ro"}, "_pragma": {"query_only(1)", "busy_timeout(5000)", "cache_size(-262144)", "mmap_size(4294967296)"}}.Encode()
	conn, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, fmt.Errorf("vulndb: open: %w", err)
	}
	conn.SetMaxOpenConns(4)
	conn.SetMaxIdleConns(4)
	fail := func(err error) (*DB, error) { _ = conn.Close(); return nil, err }
	var version int
	if err := conn.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return fail(fmt.Errorf("vulndb: schema: %w", err))
	}
	if version != 1 {
		return fail(fmt.Errorf("vulndb: unsupported schema version %d", version))
	}
	var n int
	if err := conn.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN
		('vuln','cve_knowledge','vuln_fts','knowledge_fts','guides','guide_cve',
		 'vuln_cwe','vuln_product','cve_cwe','cwe_technique','mitre_technique',
		 'mitre_tactic','mitre_group','metadata')`).Scan(&n); err != nil || n != 14 {
		return fail(fmt.Errorf("vulndb: incomplete schema (objects=%d, error=%v)", n, err))
	}
	db := &DB{conn: conn}
	db.lookupVuln, err = conn.Prepare("SELECT " + vulnColumns + " FROM vuln v WHERE cve_id=?")
	if err != nil {
		return fail(err)
	}
	db.lookupKnowledge, err = conn.Prepare(`SELECT cve_id,analysis,attack_vector,impact,remediation,"references",
	 conversation_json,source_file,source_line,completeness,field_evidence_json FROM cve_knowledge WHERE cve_id=?`)
	if err != nil {
		return fail(err)
	}
	return db, nil
}

func (db *DB) Close() error { return db.conn.Close() }

func normalizeCVE(id string) (string, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if !cvePattern.MatchString(id) {
		return "", fmt.Errorf("vulndb: invalid CVE ID %q", id)
	}
	return id, nil
}

const vulnColumns = `v.id,v.cve_id,v.ghsa_id,v.title,v.description,v.published,v.modified,
 v.cvss_score,v.cvss_severity,v.cvss_version,v.vendor_product,v.affected_packages,v.cwe,
 v.kev,v.kev_date_added,v.kev_ransomware,v.epss,v.epss_percentile,v.exploit_available,
 v.exploit_links,v.sources,v."references",v.source_row`

type scanner interface{ Scan(...any) error }

func scanVuln(row scanner) (Vulnerability, error) {
	var v Vulnerability
	var kev, exploit string
	err := row.Scan(&v.ID, &v.CVEID, &v.GHSAID, &v.Title, &v.Description,
		&v.Published, &v.Modified, &v.CVSSScore, &v.CVSSSeverity, &v.CVSSVersion,
		&v.VendorProduct, &v.AffectedPackages, &v.CWE, &kev, &v.KEVDateAdded,
		&v.KEVRansomware, &v.EPSS, &v.EPSSPercentile, &exploit, &v.ExploitLinks,
		&v.Sources, &v.References, &v.SourceRow)
	v.KEV, v.ExploitAvailable = kev == "yes", exploit == "yes"
	return v, err
}

// LookupCVE joins independent CSV and master coverage, including historical
// knowledge-only CVEs. Neither dataset is silently promoted to the other.
func (db *DB) LookupCVE(id string) (*CVERecord, error) {
	return db.LookupCVEContext(context.Background(), id)
}

// LookupCVEContext is LookupCVE with a caller-supplied context, so a server-side
// timeout can abort both statements instead of leaking a long-running query.
func (db *DB) LookupCVEContext(ctx context.Context, id string) (*CVERecord, error) {
	id, err := normalizeCVE(id)
	if err != nil {
		return nil, err
	}
	result := &CVERecord{CVEID: id}
	v, err := scanVuln(db.lookupVuln.QueryRowContext(ctx, id))
	if err == nil {
		result.Vulnerability = &v
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var k Knowledge
	var refs string
	err = db.lookupKnowledge.QueryRowContext(ctx, id).Scan(&k.CVEID, &k.Analysis, &k.AttackVector,
		&k.Impact, &k.Remediation, &refs, &k.ConversationJSON, &k.SourceFile,
		&k.SourceLine, &k.Completeness, &k.FieldEvidenceJSON)
	if err == nil {
		if err := json.Unmarshal([]byte(refs), &k.References); err != nil {
			return nil, fmt.Errorf("vulndb: corrupt knowledge references: %w", err)
		}
		result.Knowledge = &k
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if result.Vulnerability == nil && result.Knowledge == nil {
		return nil, ErrNotFound
	}
	return result, nil
}

func ftsQuery(q string) string {
	terms := strings.Fields(q)
	for i := range terms {
		terms[i] = `"` + strings.ReplaceAll(terms[i], `"`, `""`) + `"`
	}
	return strings.Join(terms, " AND ")
}

func likeLiteral(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.TrimSpace(s)) + "%"
}

func parseDate(s string) (time.Time, error) {
	for _, layout := range []string{time.DateOnly, time.RFC3339Nano, "2006-01-02T15:04:05.999999999"} {
		if date, err := time.Parse(layout, s); err == nil {
			return date, nil
		}
	}
	return time.Time{}, fmt.Errorf("vulndb: invalid published date %q", s)
}

// Search matches literal whitespace-separated FTS terms (AND); punctuation is
// safely quoted, so CWE-862 and user quotes never become FTS query operators.
// A standalone CWE ID searches exact normalized CWE tokens. FTS results use
// index traversal order; unranked bounded retrieval avoids scoring every hit.
func (db *DB) Search(q string, f Filters) ([]Vulnerability, error) {
	return db.SearchContext(context.Background(), q, f)
}

// SearchContext is Search with a caller-supplied context. Validation happens
// before any statement runs; cancellation is passed to the retrieval query.
func (db *DB) SearchContext(ctx context.Context, q string, f Filters) ([]Vulnerability, error) {
	if f.Limit < 0 || f.Limit > 1000 || f.Offset < 0 {
		return nil, errors.New("vulndb: limit must be 0..1000 and offset nonnegative")
	}
	if f.Limit == 0 {
		f.Limit = 20
	}
	invalidScore := func(v *float64, maximum float64) bool {
		return v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 || *v > maximum)
	}
	if invalidScore(f.MinCVSS, 10) || invalidScore(f.MaxCVSS, 10) ||
		f.MinCVSS != nil && f.MaxCVSS != nil && *f.MinCVSS > *f.MaxCVSS ||
		invalidScore(f.MinEPSS, 1) {
		return nil, errors.New("vulndb: invalid score bounds")
	}
	var from, to time.Time
	var err error
	if f.PublishedFrom != "" {
		from, err = parseDate(f.PublishedFrom)
		if err != nil {
			return nil, err
		}
	}
	if f.PublishedTo != "" {
		to, err = parseDate(f.PublishedTo)
		if err != nil {
			return nil, err
		}
		if len(f.PublishedTo) == 10 {
			to = to.AddDate(0, 0, 1)
		}
	}
	if !from.IsZero() && !to.IsZero() && (from.After(to) || len(f.PublishedTo) == 10 && from.Equal(to)) {
		return nil, errors.New("vulndb: reversed published range")
	}
	query := "SELECT " + vulnColumns + " FROM vuln v"
	var where []string
	var args []any
	q = strings.TrimSpace(q)
	if cwePattern.MatchString(strings.ToUpper(q)) && !f.Knowledge {
		query += " JOIN vuln_cwe q_cwe ON q_cwe.vuln_id=v.id"
		where = append(where, "q_cwe.cwe=?")
		args = append(args, strings.ToUpper(q))
	} else if q != "" {
		if f.Knowledge {
			query += " JOIN cve_knowledge k ON k.cve_id=v.cve_id JOIN knowledge_fts ON knowledge_fts.rowid=k.rowid"
			where = append(where, "knowledge_fts MATCH ?")
		} else {
			query += " JOIN vuln_fts ON vuln_fts.rowid=v.rowid"
			where = append(where, "vuln_fts MATCH ?")
		}
		args = append(args, ftsQuery(q))
	}
	for _, bound := range []struct {
		clause string
		value  *float64
	}{{"v.cvss_score>=?", f.MinCVSS}, {"v.cvss_score<=?", f.MaxCVSS}, {"v.epss>=?", f.MinEPSS}} {
		if bound.value != nil {
			where = append(where, bound.clause)
			args = append(args, *bound.value)
		}
	}
	if f.CWE != "" {
		cwe := strings.ToUpper(strings.TrimSpace(f.CWE))
		if !cwePattern.MatchString(cwe) {
			return nil, errors.New("vulndb: invalid CWE filter")
		}
		query += " JOIN vuln_cwe filter_cwe ON filter_cwe.vuln_id=v.id"
		where = append(where, "filter_cwe.cwe=?")
		args = append(args, cwe)
	}
	if f.KEV != nil {
		where = append(where, "v.kev=?")
		value := "no"
		if *f.KEV {
			value = "yes"
		}
		args = append(args, value)
	}
	if f.VendorProduct != "" {
		where = append(where, `v.vendor_product LIKE ? ESCAPE '\'`)
		args = append(args, likeLiteral(f.VendorProduct))
	}
	if f.PublishedFrom != "" {
		where = append(where, "julianday(v.published)>=julianday(?)")
		args = append(args, from.UTC().Format(time.RFC3339Nano))
	}
	if f.PublishedTo != "" {
		if len(f.PublishedTo) == 10 {
			where = append(where, "julianday(v.published)<julianday(?)")
		} else {
			where = append(where, "julianday(v.published)<=julianday(?)")
		}
		args = append(args, to.UTC().Format(time.RFC3339Nano))
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " LIMIT ? OFFSET ?"
	args = append(args, f.Limit, f.Offset)
	return db.queryVulns(ctx, query, args...)
}

func (db *DB) queryVulns(ctx context.Context, query string, args ...any) ([]Vulnerability, error) {
	rows, err := db.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]Vulnerability, 0)
	for rows.Next() {
		v, err := scanVuln(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, v)
	}
	return results, rows.Err()
}

// SimilarCVE requires an exact shared CWE token and an exact, case-insensitive
// vendor:product token. Unknown scores sort last; ties sort by ID. It returns
// up to 20 records and excludes the input CVE and all non-CVE advisories.
func (db *DB) SimilarCVE(id string) ([]Vulnerability, error) {
	return db.SimilarCVEContext(context.Background(), id)
}

// SimilarCVEContext is SimilarCVE with a caller-supplied context.
func (db *DB) SimilarCVEContext(ctx context.Context, id string) ([]Vulnerability, error) {
	id, err := normalizeCVE(id)
	if err != nil {
		return nil, err
	}
	var sourceID string
	var score *float64
	if err := db.conn.QueryRowContext(ctx, "SELECT id,cvss_score FROM vuln WHERE cve_id=?", id).Scan(&sourceID, &score); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return db.queryVulns(ctx, "SELECT "+vulnColumns+` FROM vuln v WHERE v.id<>? AND v.cve_id IS NOT NULL
	 AND v.id IN (SELECT candidate.vuln_id FROM vuln_cwe candidate JOIN vuln_cwe source ON source.cwe=candidate.cwe WHERE source.vuln_id=?)
	 AND EXISTS (SELECT 1 FROM vuln_product candidate JOIN vuln_product source ON source.product=candidate.product
	             WHERE candidate.vuln_id=v.id AND source.vuln_id=?)
	 ORDER BY v.cvss_score IS NULL,abs(v.cvss_score-?),v.id LIMIT 20`,
		sourceID, sourceID, sourceID, score)
}

func appendUnique(target []string, values ...string) []string {
	for _, v := range values {
		if v == "" {
			continue
		}
		found := false
		for _, old := range target {
			if old == v {
				found = true
				break
			}
		}
		if !found {
			target = append(target, v)
		}
	}
	return target
}

// MethodFor combines verbatim master and CVE-linked instruction excerpts with
// record-level attribution. Empty fields indicate missing source evidence.
func (db *DB) MethodFor(id string) (*Method, error) {
	id, err := normalizeCVE(id)
	if err != nil {
		return nil, err
	}
	rows, err := db.conn.Query(`SELECT source_file,source_line,analysis,attack_vector,impact,
	 remediation,"references",field_evidence_json FROM cve_knowledge WHERE cve_id=?
	 UNION ALL SELECT g.source_file,g.source_record,g.body,g.attack_vector,g.impact,
	 g.remediation,g.references_json,g.field_evidence_json FROM guides g
	 JOIN guide_cve c ON c.guide_id=g.id WHERE c.cve_id=? ORDER BY 1,2`, id, id)
	if err != nil {
		return nil, err
	}
	method := &Method{CVEID: id, References: []string{}, Sources: []MethodSource{}, Mappings: []Mapping{}}
	var vectors, impacts, remedies []string
	for rows.Next() {
		var source MethodSource
		var refs string
		if err := rows.Scan(&source.SourceFile, &source.SourceRecord, &source.Analysis,
			&source.AttackVector, &source.Impact, &source.Remediation, &refs, &source.FieldEvidenceJSON); err != nil {
			rows.Close()
			return nil, err
		}
		if err := json.Unmarshal([]byte(refs), &source.References); err != nil {
			rows.Close()
			return nil, err
		}
		method.Sources = append(method.Sources, source)
		vectors = appendUnique(vectors, source.AttackVector)
		impacts = appendUnique(impacts, source.Impact)
		remedies = appendUnique(remedies, source.Remediation)
		method.References = appendUnique(method.References, source.References...)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var csvSource MethodSource
	var csvReferences string
	err = db.conn.QueryRow(`SELECT description,"references",source_row FROM vuln WHERE cve_id=?`, id).Scan(
		&csvSource.Analysis, &csvReferences, &csvSource.SourceRecord)
	if err == nil {
		csvSource.SourceFile = "cve-agg/cve_aggregation_20261211/vulnerabilities_2020-2026_combined.csv"
		csvSource.FieldEvidenceJSON = "{}"
		csvSource.References = appendUnique([]string{}, strings.Split(csvReferences, ";")...)
		method.References = appendUnique(method.References, csvSource.References...)
		method.Sources = append(method.Sources, csvSource)
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if len(method.Sources) == 0 {
		return nil, ErrNotFound
	}
	method.AttackVector, method.Impact, method.Remediation = strings.Join(vectors, "\n\n"), strings.Join(impacts, "\n\n"), strings.Join(remedies, "\n\n")
	edges, err := db.conn.Query(`SELECT c.cwe,t.id,t.name,c.source_file,c.source_record,c.evidence,
	 w.source_file,w.source_record,w.evidence FROM cve_cwe c JOIN cwe_technique w ON w.cwe=c.cwe
	 JOIN mitre_technique t ON t.id=w.technique_id WHERE c.cve_id=? ORDER BY c.cwe,t.id,c.source_file,c.source_record,w.source_file,w.source_record`, id)
	if err != nil {
		return nil, err
	}
	defer edges.Close()
	for edges.Next() {
		var m Mapping
		if err := edges.Scan(&m.CWE, &m.TechniqueID, &m.TechniqueName, &m.CVESourceFile,
			&m.CVESourceRecord, &m.CVEEvidence, &m.TechniqueSourceFile,
			&m.TechniqueSourceRecord, &m.TechniqueEvidence); err != nil {
			return nil, err
		}
		method.Mappings = append(method.Mappings, m)
	}
	return method, edges.Err()
}

func (db *DB) Stats() (Statistics, error) {
	return db.StatsContext(context.Background())
}

// StatsContext is Stats with a caller-supplied context.
func (db *DB) StatsContext(ctx context.Context) (Statistics, error) {
	var s Statistics
	err := db.conn.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM vuln),(SELECT count(cve_id) FROM vuln),
	 (SELECT count(*) FROM cve_knowledge),(SELECT count(*) FROM vuln WHERE cve_id IS NULL),
	 (SELECT count(*) FROM mitre_technique),(SELECT count(*) FROM mitre_tactic),
	 (SELECT count(*) FROM mitre_group),(SELECT count(*) FROM guides),
	 (SELECT count(*) FROM vuln WHERE kev='yes'),
	 coalesce((SELECT min(published) FROM vuln WHERE published<>''),''),
	 coalesce((SELECT max(published) FROM vuln WHERE published<>''),'')`).Scan(
		&s.Vulnerabilities, &s.DistinctCVEs, &s.Knowledge, &s.NonCVEs, &s.Techniques,
		&s.Tactics, &s.Groups, &s.Guides, &s.KEV, &s.FirstPublished, &s.LastPublished)
	if err != nil {
		return s, err
	}
	rows, err := db.conn.QueryContext(ctx, `SELECT DISTINCT CAST(substr(published,1,4) AS INTEGER)
	 FROM vuln WHERE substr(published,1,4) GLOB '[0-9][0-9][0-9][0-9]' ORDER BY 1`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	s.PublishedYears = []int{}
	for rows.Next() {
		var year int
		if err := rows.Scan(&year); err != nil {
			return s, err
		}
		s.PublishedYears = append(s.PublishedYears, year)
	}
	return s, rows.Err()
}

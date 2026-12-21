// Package playbooks exposes the read-only Strix playbook registry: vulnerability
// class -> one Markdown check procedure under skills/strix-playbooks.
//
// Scope (deliberate): no server wiring, no planner/worker call chain, no change to
// report_finding. Loading is tolerant — a missing or unexpected file is reported as
// an issue and logged, never fatal, because the registry is an aid, not a critical
// path. Unknown classes must return "not found"; this package never guesses.
package playbooks

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed registry.json
var embeddedRegistry []byte

// RequiredSections lists the headings every playbook must carry. Tests enforce them;
// Load only reports them as issues so a half-written playbook cannot break a build.
var RequiredSections = []string{
	"## 适用条件",
	"## 检查步骤",
	"## 判定标准",
	"## 证据要求",
	"## 禁区",
}

// Playbook is one registry entry. Tools names either an ARTEX tool key or a command
// that exists in the sandbox image; EvidenceGaps record capabilities this tree does
// not have, so a reader is never told to use something absent.
type Playbook struct {
	Class        string   `json:"class"`
	Aliases      []string `json:"aliases,omitempty"`
	Title        string   `json:"title"`
	Path         string   `json:"path"`
	Summary      string   `json:"summary"`
	Tools        []string `json:"tools"`
	EvidenceGaps []string `json:"evidence_gaps,omitempty"`
	Forbidden    []string `json:"forbidden"`
	Note         string   `json:"note,omitempty"`

	// Available is false when the Markdown file referenced by Path is missing at load
	// time. The entry stays visible so an operator sees the gap instead of a 404.
	Available bool   `json:"-"`
	Issue     string `json:"-"`
}

type document struct {
	FormatVersion int        `json:"format_version"`
	Note          string     `json:"note"`
	Root          string     `json:"root"`
	Classes       []Playbook `json:"classes"`
}

// Registry is an immutable lookup table built by Load.
type Registry struct {
	root    string
	note    string
	byClass map[string]*Playbook
	ordered []*Playbook
	issues  []string
}

// Load parses the embedded registry and validates it against skillsRoot (the directory
// that contains strix-playbooks/). It never fails on a missing file: issues are
// returned in the caller-visible list and logged once.
func Load(skillsRoot string) *Registry {
	reg, err := Parse(embeddedRegistry)
	if err != nil {
		// A malformed embedded registry is a build-time defect, not an operator error.
		log.Printf("[playbooks] 内嵌注册表损坏: %v", err)
		return &Registry{byClass: map[string]*Playbook{}}
	}
	reg.Validate(skillsRoot)
	for _, issue := range reg.issues {
		log.Printf("[playbooks] %s", issue)
	}
	return reg
}

// Parse builds a registry from raw JSON without touching the filesystem.
func Parse(data []byte) (*Registry, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.FormatVersion != 1 {
		return nil, fmt.Errorf("playbooks: unsupported format_version %d", doc.FormatVersion)
	}
	reg := &Registry{byClass: map[string]*Playbook{}, note: doc.Note}
	seen := map[string]string{}
	for _, entry := range doc.Classes {
		key := normalize(entry.Class)
		if key == "" {
			reg.issues = append(reg.issues, "注册表存在空类别，已跳过")
			continue
		}
		if prev, dup := seen[key]; dup {
			reg.issues = append(reg.issues, fmt.Sprintf("类别 %q 重复（与 %q 冲突）", entry.Class, prev))
			continue
		}
		seen[key] = entry.Class
		pb := &Playbook{}
		*pb = entry
		reg.byClass[key] = pb
		for _, alias := range entry.Aliases {
			ak := normalize(alias)
			if ak == "" {
				continue
			}
			if prev, dup := seen[ak]; dup {
				reg.issues = append(reg.issues, fmt.Sprintf("别名 %q 与类别 %q 冲突", alias, prev))
				continue
			}
			seen[ak] = entry.Class
			reg.byClass[ak] = pb
		}
		reg.ordered = append(reg.ordered, pb)
	}
	sort.Slice(reg.ordered, func(i, j int) bool { return reg.ordered[i].Class < reg.ordered[j].Class })
	return reg, nil
}

// Validate checks paths and required headings against skillsRoot. Issues are recorded
// on the registry; nothing is returned as an error.
func (r *Registry) Validate(skillsRoot string) {
	if r == nil {
		return
	}
	r.root = skillsRoot
	root, err := filepath.Abs(skillsRoot)
	if err != nil {
		r.issues = append(r.issues, "无法解析 skills 根目录: "+err.Error())
		return
	}
	paths := map[string]string{}
	for _, entry := range r.ordered {
		entry.Available = false
		if entry.Path == "" {
			entry.Issue = "缺少 path"
			r.issues = append(r.issues, entry.Class+": 缺少 path")
			continue
		}
		if strings.Contains(entry.Path, "..") || filepath.IsAbs(entry.Path) {
			entry.Issue = "path 必须是 skills 根下的相对路径"
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		if !strings.HasSuffix(entry.Path, ".md") {
			entry.Issue = "path 必须是 .md"
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		if prev, dup := paths[entry.Path]; dup {
			entry.Issue = "path 与 " + prev + " 重复"
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		paths[entry.Path] = entry.Class
		full := filepath.Join(root, filepath.FromSlash(entry.Path))
		rel, err := filepath.Rel(root, full)
		if err != nil || strings.HasPrefix(rel, "..") {
			entry.Issue = "path 逃出 skills 根"
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			entry.Issue = "剧本文件缺失: " + entry.Path
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		text := string(raw)
		var missing []string
		for _, section := range RequiredSections {
			if !strings.Contains(text, section) {
				missing = append(missing, section)
			}
		}
		if len(entry.EvidenceGaps) > 0 && !strings.Contains(text, "## EVIDENCE_GAP") {
			missing = append(missing, "## EVIDENCE_GAP")
		}
		if len(missing) > 0 {
			entry.Issue = "缺少章节: " + strings.Join(missing, "、")
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		if strings.Contains(text, "```") && looksLikeWeaponized(text) {
			entry.Issue = "剧本疑似包含可直接执行的攻击代码"
			r.issues = append(r.issues, entry.Class+": "+entry.Issue)
			continue
		}
		entry.Available = true
	}
}

// looksLikeWeaponized is a narrow heuristic: a fenced block that both runs a shell and
// mentions a destructive/exfiltration verb. It is deliberately conservative, since
// playbooks legitimately show read-only commands.
func looksLikeWeaponized(text string) bool {
	lower := strings.ToLower(text)
	verbs := []string{"curl -d", "wget --post", "nc -e", "bash -i", "/dev/tcp", "chmod +x", "base64 -d |"}
	for _, v := range verbs {
		if strings.Contains(lower, v) {
			return true
		}
	}
	return false
}

// PlaybookFor resolves a class or alias. Unknown input returns (zero, false) — never a
// best-effort guess, so a planner cannot be silently pointed at the wrong procedure.
func (r *Registry) PlaybookFor(class string) (Playbook, bool) {
	if r == nil {
		return Playbook{}, false
	}
	key := normalize(class)
	if key == "" {
		return Playbook{}, false
	}
	if pb, ok := r.byClass[key]; ok {
		return *pb, true
	}
	return Playbook{}, false
}

// Classes returns every entry sorted by class name (aliases are not duplicated).
func (r *Registry) Classes() []Playbook {
	if r == nil {
		return nil
	}
	out := make([]Playbook, 0, len(r.ordered))
	for _, pb := range r.ordered {
		out = append(out, *pb)
	}
	return out
}

// Issues returns the problems found while validating the registry against disk.
func (r *Registry) Issues() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.issues))
	copy(out, r.issues)
	return out
}

// Note is the registry-level caveat shown next to the class list.
func (r *Registry) Note() string {
	if r == nil {
		return ""
	}
	return r.note
}

// normalize lower-cases, trims, and collapses separators so "SQL Injection",
// "sql-injection" and "sql_injection" all resolve to the same entry.
func normalize(class string) string {
	s := strings.ToLower(strings.TrimSpace(class))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), "-")
	return s
}

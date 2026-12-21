package playbooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// repoSkills is the skills directory as shipped in the repository.
const repoSkills = "../skills"

// packageFor maps a command name used in a playbook to the Debian package that
// provides it, when the command itself is not spelled out in the image definition.
// Only entries that are genuinely provided by that package belong here.
var packageFor = map[string]string{
	"nc": "netcat-openbsd",
}

func loadRepo(t *testing.T) *Registry {
	t.Helper()
	reg := Load(repoSkills)
	if reg == nil {
		t.Fatal("Load returned nil")
	}
	return reg
}

func TestRegistryMatchesRepository(t *testing.T) {
	reg := loadRepo(t)
	if issues := reg.Issues(); len(issues) != 0 {
		t.Fatalf("registry has issues: %v", issues)
	}
	classes := reg.Classes()
	if len(classes) != 10 {
		t.Fatalf("class count = %d, want 10: %+v", len(classes), classes)
	}
	seen := map[string]bool{}
	for _, pb := range classes {
		if pb.Class == "" || pb.Title == "" || pb.Summary == "" || pb.Path == "" {
			t.Errorf("%q has empty identifying fields: %+v", pb.Class, pb)
		}
		if !pb.Available {
			t.Errorf("%s unavailable: %s", pb.Class, pb.Issue)
		}
		if len(pb.Tools) == 0 || len(pb.Forbidden) == 0 {
			t.Errorf("%s must declare tools and forbidden operations", pb.Class)
		}
		if !strings.HasPrefix(pb.Path, "strix-playbooks/") {
			t.Errorf("%s path is outside strix-playbooks: %s", pb.Class, pb.Path)
		}
		if seen[pb.Class] {
			t.Errorf("duplicate class %s", pb.Class)
		}
		seen[pb.Class] = true
	}
	if strings.TrimSpace(reg.Note()) == "" {
		t.Error("registry note is empty")
	}
}

func TestEveryPlaybookHasRequiredSections(t *testing.T) {
	reg := loadRepo(t)
	for _, pb := range reg.Classes() {
		raw, err := os.ReadFile(filepath.Join(repoSkills, filepath.FromSlash(pb.Path)))
		if err != nil {
			t.Fatalf("%s: %v", pb.Class, err)
		}
		text := string(raw)
		for _, section := range RequiredSections {
			if !strings.Contains(text, section) {
				t.Errorf("%s missing section %q", pb.Class, section)
			}
		}
		if len(pb.EvidenceGaps) > 0 && !strings.Contains(text, "## EVIDENCE_GAP") {
			t.Errorf("%s declares evidence gaps but the file has no section for them", pb.Class)
		}
		if !strings.Contains(text, "`"+pb.Class+"`") {
			t.Errorf("%s file does not name its own class", pb.Class)
		}
	}
}

// treeTools collects every tool name the tree really provides: ARTEX tool keys plus
// commands mentioned in the sandbox image definition or a shipped skill.
func treeTools(t *testing.T) (map[string]bool, string) {
	t.Helper()
	set := map[string]bool{}
	for _, tool := range actool.DefaultTools() {
		set[tool.Name()] = true
	}
	ts := agent.NewToolSet(nil, "")
	for _, tool := range ts.WorkerTools() {
		set[tool.Name()] = true
	}
	texts := []string{}
	if raw, err := os.ReadFile("../Dockerfile.sandbox"); err == nil {
		texts = append(texts, string(raw))
	} else {
		t.Fatalf("read Dockerfile.sandbox: %v", err)
	}
	skills, err := filepath.Glob(filepath.Join(repoSkills, "*", "SKILL.md"))
	if err != nil || len(skills) == 0 {
		t.Fatalf("no SKILL.md found: %v", err)
	}
	for _, path := range skills {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		texts = append(texts, string(raw))
	}
	haystack := strings.Join(texts, "\n")
	for command, pkg := range packageFor {
		if containsWord(haystack, pkg) {
			set[command] = true // provided by that Debian package
		}
	}
	return set, haystack
}

func containsWord(haystack, word string) bool {
	return regexp.MustCompile(`\b` + regexp.QuoteMeta(word) + `\b`).MatchString(haystack)
}

func TestPlaybookToolsExistInTree(t *testing.T) {
	reg := loadRepo(t)
	known, haystack := treeTools(t)
	for _, pb := range reg.Classes() {
		for _, tool := range pb.Tools {
			if known[tool] || containsWord(haystack, tool) {
				continue
			}
			t.Errorf("%s references %q, which is neither an ARTEX tool nor present in the sandbox image/skills", pb.Class, tool)
		}
	}
	// Capabilities we know are absent must be declared as gaps, never as tools.
	for _, pb := range reg.Classes() {
		for _, tool := range pb.Tools {
			switch tool {
			case "nuclei", "sqlmap", "ffuf", "gobuster", "interactsh", "caido", "jwt_tool", "hashcat":
				t.Errorf("%s lists absent capability %q as a tool; it belongs in evidence_gaps", pb.Class, tool)
			}
		}
	}
}

func TestPlaybookForResolvesAliases(t *testing.T) {
	reg := loadRepo(t)
	cases := map[string]string{
		"rce":                  "rce",
		"RCE":                  "rce",
		" command-injection ":  "rce",
		"SQL Injection":        "sqli",
		"sql_injection":        "sqli",
		"跨站脚本":                 "xss",
		"idor":                 "idor",
		"BOLA":                 "idor",
		"file-upload":          "file-inclusion-upload",
		"business logic":       "business-logic",
		"race-condition":       "business-logic",
		"json-web-token":       "jwt",
	}
	for input, want := range cases {
		pb, ok := reg.PlaybookFor(input)
		if !ok {
			t.Errorf("PlaybookFor(%q) = not found, want %s", input, want)
			continue
		}
		if pb.Class != want {
			t.Errorf("PlaybookFor(%q) = %s, want %s", input, pb.Class, want)
		}
	}
}

func TestPlaybookForRejectsUnknownClasses(t *testing.T) {
	reg := loadRepo(t)
	for _, input := range []string{
		"", "   ", "deserialization", "csrf", "ssrf2", "sql", "xss-反射",
		"../../etc/passwd", "rce; rm -rf /", "unknown-class",
	} {
		if pb, ok := reg.PlaybookFor(input); ok {
			t.Errorf("PlaybookFor(%q) resolved to %s; unknown input must not guess", input, pb.Class)
		}
	}
}

func TestMissingFileIsReportedNotFatal(t *testing.T) {
	dir := t.TempDir()
	// Only the README exists; every referenced playbook is missing.
	if err := os.MkdirAll(filepath.Join(dir, "strix-playbooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "strix-playbooks", "README.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	reg, err := Parse(embeddedRegistry)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	reg.Validate(dir) // must not panic or fail
	issues := reg.Issues()
	if len(issues) != 10 {
		t.Fatalf("issues = %d, want one per playbook: %v", len(issues), issues)
	}
	for _, pb := range reg.Classes() {
		if pb.Available {
			t.Errorf("%s reported available although the file is missing", pb.Class)
		}
		if pb.Issue == "" {
			t.Errorf("%s has no issue text", pb.Class)
		}
	}
	// The entry still resolves so the operator sees the gap, not a silent 404.
	if _, ok := reg.PlaybookFor("sqli"); !ok {
		t.Error("entry disappeared from the registry when its file was missing")
	}
}

func TestParseRejectsBrokenRegistries(t *testing.T) {
	base := map[string]any{
		"format_version": 1,
		"note":           "n",
		"root":           "strix-playbooks",
		"classes": []map[string]any{
			{"class": "a", "title": "A", "path": "strix-playbooks/a.md", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
			{"class": "a", "title": "dup", "path": "strix-playbooks/b.md", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
			{"class": "c", "title": "C", "path": "../escape.md", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
			{"class": "d", "title": "D", "path": "strix-playbooks/a.md", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
			{"class": "e", "title": "E", "path": "strix-playbooks/e.txt", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
			{"class": "f", "aliases": []string{"A"}, "title": "F", "path": "strix-playbooks/f.md", "summary": "s",
				"tools": []string{"Bash"}, "forbidden": []string{"x"}},
		},
	}
	raw, _ := json.Marshal(base)
	reg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	reg.Validate(t.TempDir())
	issues := strings.Join(reg.Issues(), "\n")
	for _, want := range []string{"重复", "必须是 skills 根下的相对路径", "必须是 .md", "别名"} {
		if !strings.Contains(issues, want) {
			t.Errorf("issues missing %q:\n%s", want, issues)
		}
	}
	if _, ok := reg.PlaybookFor("a"); !ok {
		t.Error("first definition of a should survive a duplicate")
	}
	if _, ok := reg.PlaybookFor("c"); !ok {
		t.Error("entry with an escaping path should still be resolvable")
	}
}

package postex

import (
	"errors"
	"fmt"
	"strings"
)

const (
	PrivEscEnum    = "privesc_enumerate"
	PrivEscExploit = "privesc_exploit"
)

// PrivEscPlan is supplied by the operator, never by a tool. EvidenceLine must
// occur as a complete line in a successful enumeration of Probe in this session.
// It establishes an observed surface, not that exploitation will succeed.
type PrivEscPlan struct {
	ID           string `json:"id"`
	Probe        string `json:"probe"`
	EvidenceLine string `json:"evidence_line"`
	Command      string `json:"command"`
}

type privEscProbe struct {
	platform string // posix, or powershell (requires a PowerShell session)
	command  string
}

// No command is assembled from agent-supplied paths, flags or expressions.
// sudo is non-interactive: a password requirement is a negative result.
var privEscProbes = map[string]privEscProbe{
	"linux_sudo":             {"posix", "sudo -n -l"},
	"linux_suid_sgid":        {"posix", "find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -print"},
	"linux_capabilities":     {"posix", "getcap -r /usr /bin /sbin /opt"},
	"linux_writable":         {"posix", "find /etc /usr/local/bin /usr/local/sbin /usr/lib/systemd/system /lib/systemd/system -xdev -writable -print"},
	"windows_services":       {"powershell", "Get-CimInstance Win32_Service | Select-Object Name,StartName,PathName,StartMode,State | ConvertTo-Json -Compress"},
	"windows_startup":        {"powershell", "Get-ItemProperty -LiteralPath 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce' | ConvertTo-Json -Compress"},
	"windows_tasks":          {"powershell", "Get-ScheduledTask | Select-Object TaskPath,TaskName,State,Principal,Actions | ConvertTo-Json -Depth 4 -Compress"},
	"container_context":      {"posix", "cat /proc/1/cgroup /proc/self/cgroup"},
	"container_capabilities": {"posix", "grep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' /proc/self/status"},
	"container_mounts":       {"posix", "cat /proc/self/mountinfo"},
}

func (p Policy) validatePrivEsc() error {
	if (p.PrivEscEnum || p.PrivEscExploit) && !p.Shell {
		return errors.New("privilege escalation requires an approved initial-access shell")
	}
	if p.PrivEscExploit && !p.PrivEscEnum {
		return errors.New("privilege escalation exploitation requires enumeration")
	}
	if len(p.PrivEscProbes) > 128 || len(p.PrivEscPlans) > 128 {
		return errors.New("too many privilege escalation target entries")
	}
	for target, probes := range p.PrivEscProbes {
		if !p.contains(target) || len(probes) > len(privEscProbes) {
			return errors.New("invalid privilege enumeration target or probe count")
		}
		seen := map[string]bool{}
		for _, probe := range probes {
			if _, ok := privEscProbes[probe]; !ok || seen[probe] {
				return errors.New("unknown or duplicate privilege enumeration probe")
			}
			seen[probe] = true
		}
	}
	for target, plans := range p.PrivEscPlans {
		if !p.contains(target) || len(plans) > 32 {
			return errors.New("invalid privilege escalation plan target or count")
		}
		seen := map[string]bool{}
		for _, plan := range plans {
			if !validPrivEscID(plan.ID) || seen[plan.ID] || !p.privEscProbeAllowed(target, plan.Probe) {
				return errors.New("plan requires a unique ID and an approved enumeration probe")
			}
			seen[plan.ID] = true
			if strings.TrimSpace(plan.EvidenceLine) == "" || len(plan.EvidenceLine) > 2048 || strings.ContainsAny(plan.EvidenceLine, "\r\n\x00") {
				return errors.New("plan requires one exact enumeration evidence line")
			}
			if err := validatePrivEscCommand(plan.Command); err != nil {
				return fmt.Errorf("plan %s: %w", plan.ID, err)
			}
		}
	}
	return nil
}

func validPrivEscID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Deliberately accepts a single literal command, with quoted literal arguments.
// Shell operators, expansions, templates, wildcards, control bytes and unmatched
// quotes are rejected, including inside quotes. Plans are still powerful exact
// operator-approved commands; this is not a sandbox or a semantic payload filter.
func validatePrivEscCommand(cmd string) error {
	if cmd == "" || cmd != strings.TrimSpace(cmd) || len(cmd) > 4096 || strings.ContainsAny(cmd, ";&|<>`$%!*?[]{}()#~@") {
		return errors.New("only an exact literal command without operators, expansions or wildcards is permitted")
	}
	var quote rune
	for _, c := range cmd {
		if c < 32 || c == 127 {
			return errors.New("command contains a control byte")
		}
		if c == '\'' || c == '"' {
			if quote == 0 {
				quote = c
			} else if quote == c {
				quote = 0
			}
		}
	}
	// Backslash quoting differs between POSIX and PowerShell. Do not accept
	// escaped quotes or a trailing escape that could consume the framing suffix.
	if quote != 0 || strings.Contains(cmd, `\"`) || strings.Contains(cmd, `\'`) || strings.HasSuffix(cmd, `\`) {
		return errors.New("ambiguous command quoting")
	}
	return nil
}

func (p Policy) privEscProbeAllowed(target, name string) bool {
	for _, probe := range p.PrivEscProbes[target] {
		if probe == name {
			_, ok := privEscProbes[name]
			return ok
		}
	}
	return false
}

func (p Policy) privEscPlan(target, id string) (PrivEscPlan, bool) {
	for _, plan := range p.PrivEscPlans[target] {
		if plan.ID == id {
			return plan, true
		}
	}
	return PrivEscPlan{}, false
}

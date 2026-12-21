package intercept

import (
	"runtime"
	"testing"
)

// requirePOSIXShellAnalysis skips fixtures that depend on POSIX shell semantics the
// static analyzer cannot reproduce on Windows:
//   - mvdan's expand.ListEnviron uppercases variable names on Windows, so loop and
//     assignment bindings (p → P) never resolve through `$p`, and every nested
//     inline script that uses one is reported as "incomplete";
//   - several snapshots compare against GNU sed output.
//
// This is a test-environment limit, not a product defect: capture behaviour is
// unchanged and the same coverage runs on Linux CI.
func requirePOSIXShellAnalysis(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows: fixtures need POSIX env-name case and GNU sed; covered on Linux CI")
	}
}

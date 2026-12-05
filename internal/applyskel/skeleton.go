// Package applyskel provides the shared POSIX /bin/sh (dash-safe) rollback
// trap wrapper used by every host-mutating apply script in Lattice.
//
// Approval tasks run under interpreter "sh", which on Debian/Ubuntu/OpenWrt is
// dash or busybox ash. Under `set -e`, `trap ... ERR` prints "trap: ERR: bad trap"
// and immediately exits 1 before any work runs. Guarding `trap lattice_on_exit EXIT`
// with a `LATTICE_APPLY_OK=0 -> 1` marker and terminating immediately on
// HUP/INT/TERM (`exit 129/130/143`, which invokes the EXIT trap once and stops
// execution) is 100% POSIX, prevents signal handlers from returning into the
// commit path, and leaves zero stray traps on completion.
package applyskel

import "strings"

// WrapPOSIXExitGuard wraps a critical apply section with a POSIX EXIT rollback
// handler and signal-exit handlers. rollbackCmds runs whenever the script exits
// before reaching the end of applyBody.
func WrapPOSIXExitGuard(rollbackCmds, applyBody string) string {
	var b strings.Builder
	b.WriteString("LATTICE_APPLY_OK=0\n")
	b.WriteString("lattice_on_exit() {\n")
	b.WriteString("  [ \"$LATTICE_APPLY_OK\" = 1 ] && return 0\n")
	for _, line := range strings.Split(strings.TrimSpace(rollbackCmds), "\n") {
		if strings.TrimSpace(line) != "" {
			b.WriteString("  ")
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	b.WriteString("}\n")
	b.WriteString("trap lattice_on_exit EXIT\n")
	b.WriteString("trap 'exit 129' HUP\n")
	b.WriteString("trap 'exit 130' INT\n")
	b.WriteString("trap 'exit 143' TERM\n")
	b.WriteString(applyBody)
	if !strings.HasSuffix(applyBody, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("LATTICE_APPLY_OK=1\n")
	b.WriteString("trap - EXIT HUP INT TERM\n")
	return b.String()
}

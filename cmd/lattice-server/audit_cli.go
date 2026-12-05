package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/LatticeNet/lattice-server/internal/audit"
)

const auditWALUsage = `usage:
  lattice-server audit-wal seal -data <state.json> [-keep-tail <records>]
  lattice-server audit-wal verify-full -data <state.json>
`

func runAuditWALCLI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, auditWALUsage)
		return errors.New("missing audit-wal subcommand")
	}
	switch args[0] {
	case "seal":
		fs := flag.NewFlagSet("audit-wal seal", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dataPath string
		var keepTail int
		fs.StringVar(&dataPath, "data", env("LATTICE_DATA", "/var/lib/lattice/state.json"), "state.json path")
		fs.IntVar(&keepTail, "keep-tail", 10000, "number of most recent audit records to keep in active tail")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		walPath := dataPath + ".audit-wal"
		anchorPath := dataPath + ".audit-anchor"
		sealed, seg, err := audit.SealPrefix(walPath, anchorPath, keepTail)
		if err != nil {
			return err
		}
		if !sealed {
			fmt.Fprintf(stdout, "audit-wal seal: active tail already <= %d records; nothing to seal\n", keepTail)
			return nil
		}
		fmt.Fprintf(stdout, "sealed %s (seq %d..%d, sha256=%s, bytes=%d)\n", seg.File, seg.StartSeq, seg.EndSeq, seg.FileSHA256, seg.Bytes)
		return nil
	case "verify-full":
		fs := flag.NewFlagSet("audit-wal verify-full", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var dataPath string
		fs.StringVar(&dataPath, "data", env("LATTICE_DATA", "/var/lib/lattice/state.json"), "state.json path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		walPath := dataPath + ".audit-wal"
		anchorPath := dataPath + ".audit-anchor"
		res, err := audit.VerifyFullChain(walPath)
		if err != nil {
			return err
		}
		if anchor, ok, aerr := audit.ReadAnchor(anchorPath); aerr != nil {
			return aerr
		} else if ok && (anchor.Count != res.Count || anchor.Head != res.Head) {
			return fmt.Errorf("full chain head (%d,%s) does not match anchor (%d,%s)", res.Count, res.Head, anchor.Count, anchor.Head)
		}
		fmt.Fprintf(stdout, "verified full audit chain: count=%d head=%s\n", res.Count, res.Head)
		return nil
	case "-h", "--help", "help":
		fmt.Fprint(stdout, auditWALUsage)
		return nil
	default:
		fmt.Fprint(stderr, auditWALUsage)
		return fmt.Errorf("unknown audit-wal subcommand %q", args[0])
	}
}

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/audit"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/store"
)

const secondFactorUsage = `usage:
  lattice-server second-factor remove -user <username> [-data <state.json>]

Removes the authenticator, the recovery codes and every passkey of one account,
and ends its sessions. The password stays, so the owner signs in with it and
sets up a new factor. Stop the server first; the command refuses while it runs.
`

// runSecondFactorCLI is the way back in for an operator who lost every factor:
// whoever is root on the server's machine can read the state anyway.
func runSecondFactorCLI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "remove" {
		fmt.Fprint(stderr, secondFactorUsage)
		if len(args) > 0 && (args[0] == "help" || args[0] == "-h" || args[0] == "--help") {
			return nil
		}
		return errors.New("want the subcommand remove")
	}
	var username, dataPath, masterKeyFile, hotPath string
	fs := flag.NewFlagSet("second-factor remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, secondFactorUsage); fs.PrintDefaults() }
	fs.StringVar(&username, "user", "", "username of the account")
	fs.StringVar(&dataPath, "data", env("LATTICE_DATA", "/var/lib/lattice/state.json"), "state file path")
	fs.StringVar(&masterKeyFile, "master-key-file", env("LATTICE_MASTER_KEY_FILE", ""), "at-rest encryption master key file")
	fs.StringVar(&hotPath, "runtime-bolt-hot-store", env("LATTICE_RUNTIME_BOLT_HOT_STORE", ""), "the bbolt sidecar the server runs with, if any")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if username = strings.TrimSpace(username); username == "" {
		return errors.New("-user is required")
	}
	info, err := os.Stat(dataPath)
	if err != nil {
		return err
	}
	if err := becomeOwner(info); err != nil {
		return err
	}
	lock, err := lockState(dataPath, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	key, err := resolveMigrationCipher(migrationCommandConfig{jsonPath: dataPath, masterKeyFile: masterKeyFile})
	if err != nil {
		return err
	}
	st, err := store.OpenWithCipher(dataPath, key.Cipher)
	if err != nil {
		return err
	}
	if hotPath != "" {
		if err := st.EnableRuntimeBoltHotStore(hotPath); err != nil {
			return errors.Join(fmt.Errorf("open %s, which a running server holds: %w", hotPath, err), st.Close())
		}
	}
	return errors.Join(removeSecondFactors(st, username, stdout), st.Close())
}

func removeSecondFactors(st *store.Store, username string, stdout io.Writer) error {
	user, ok := st.UserByUsername(username)
	if !ok {
		return fmt.Errorf("no account is called %q", username)
	}
	passkeys, err := st.RemoveSecondFactors(user.ID)
	if err != nil {
		return err
	}
	if err := audit.Record(st, model.AuditEvent{ID: id.New("audit"), ActorID: "server-machine", Action: "second_factor.remove", Scope: "user:admin", Decision: "allow",
		Reason: "removed on the server's machine", Metadata: map[string]string{"target": user.ID, "username": user.Username, "authenticator": strconv.FormatBool(user.TOTPEnabled), "passkeys": strconv.Itoa(passkeys)}}); err != nil {
		return fmt.Errorf("the factors are removed, but the audit record was not written: %w", err)
	}
	fmt.Fprintf(stdout, "%s: authenticator removed: %t, passkeys removed: %d. Start the server and sign in with the password.\n", user.Username, user.TOTPEnabled, passkeys)
	return nil
}

// lockState takes the lock that says somebody uses the state file. Servers
// share it, so one that takes over from another is never kept from starting; a
// command that writes the state takes it alone. It lasts until Close.
func lockState(dataPath string, alone bool) (*os.File, error) {
	f, err := os.OpenFile(dataPath+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the state path the operator named, plus a fixed suffix
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_SH
	if alone {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("the state is in use: stop the server first")
		}
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return f, nil
}

// becomeOwner gives up root for the owner of the state file, so that every
// file the command writes stays readable for the server.
func becomeOwner(info os.FileInfo) error {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() != 0 || owner.Uid == 0 {
		return nil
	}
	if err := errors.Join(syscall.Setgroups([]int{int(owner.Gid)}), syscall.Setgid(int(owner.Gid)), syscall.Setuid(int(owner.Uid))); err != nil {
		return fmt.Errorf("become the owner of the state file: %w", err)
	}
	return nil
}

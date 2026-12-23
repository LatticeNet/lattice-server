package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
)

// /api/version and /readyz answer everybody, because monitors, the witness and
// the deploy tools ask before they could log in. Everybody learns the status;
// the build and the checks behind the status are for a caller with a login and
// for the machine the server runs on.

// callerSeesDetails reports whether the request carries a valid session or
// token, or comes from this machine itself. The deploy tools ask from there
// without a login and compare the build they started.
//
// A request from this machine reaches the server from a loopback address, or
// from a trusted proxy's when a container network stands between, and carries
// no forwarding header. One that a reverse proxy passes on carries at least
// one, whoever sent it.
func (s *Server) callerSeesDetails(r *http.Request) bool {
	if s.fromThisMachine(r) {
		return true
	}
	if _, err := r.Cookie("lattice_session"); err != nil && bearerToken(r) == "" {
		return false
	}
	// Checking a token costs a key derivation, so it counts as an API call.
	if !s.apiLimiter.Allow(s.clientIP(r)) {
		return false
	}
	_, err := s.principalFromRequest(r)
	return err == nil
}

func (s *Server) fromThisMachine(r *http.Request) bool {
	for _, header := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip", "Cf-Connecting-Ip"} {
		if len(r.Header.Values(header)) > 0 {
			return false
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return peer.Unmap().IsLoopback() || s.trustProxy && isTrustedProxy(peer, s.trustedProxies)
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.callerSeesDetails(r) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	build := s.build
	_, build.TaskExecutionDisabled = s.cutoff.Fleet()
	writeJSON(w, http.StatusOK, struct {
		Status string `json:"status"`
		BuildInfo
	}{"ok", build})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	status := "ok"
	code := http.StatusOK
	checks := map[string]string{}
	if err := s.store.ReadyCheck(); err != nil {
		status = "error"
		code = http.StatusServiceUnavailable
		checks["store"] = err.Error()
	} else {
		checks["store"] = "ok"
	}
	// Readiness reports what the last chain walk found. It used to run its own,
	// which meant every probe read the whole append-only log, holding the store
	// lock for six seconds on a million records. The walk now happens on a
	// timer; a probe that outran it, or a verifier that has stopped running,
	// says so instead of reporting a stale "ok".
	walCheck, ok := s.auditWALReadiness(s.now())
	if !ok {
		status = "error"
		code = http.StatusServiceUnavailable
	}
	checks["audit_wal"] = walCheck
	lease := s.activeWitnessMaintenanceLease(s.now())
	if lease != nil {
		// The witness reads it here and has no login.
		if raw, err := json.Marshal(lease); err == nil {
			w.Header().Set("X-Lattice-Witness-Lease", base64.StdEncoding.EncodeToString(raw))
		}
	}
	respBody := map[string]any{"status": status}
	if s.callerSeesDetails(r) {
		respBody["checks"] = checks
		if lease != nil {
			respBody["witness_lease"] = lease
		}
	}
	writeJSON(w, code, respBody)
}

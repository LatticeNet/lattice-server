package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/LatticeNet/lattice-server/internal/cutoff"
	"github.com/LatticeNet/lattice-server/internal/geoip"
	"github.com/LatticeNet/lattice-server/internal/graph"
	"github.com/LatticeNet/lattice-server/internal/logstore"
	"github.com/LatticeNet/lattice-server/internal/metricsdb"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/secret"
	"github.com/LatticeNet/lattice-server/internal/selfdns"
	"github.com/LatticeNet/lattice-server/internal/server"
	"github.com/LatticeNet/lattice-server/internal/store"
	"github.com/LatticeNet/lattice-server/internal/tracestore"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		if err := runMigrationCLI(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "migrate: %v\n", err)
			os.Exit(2)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "audit-wal" {
		if err := runAuditWALCLI(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "audit-wal: %v\n", err)
			os.Exit(2)
		}
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "second-factor" {
		if err := runSecondFactorCLI(os.Args[2:], os.Stdout, os.Stderr); err != nil {
			fmt.Fprintf(os.Stderr, "second-factor: %v\n", err)
			os.Exit(2)
		}
		return
	}

	var listen string
	var dataPath string
	var webRoot string
	var secureCookies bool
	var trustProxy bool
	var trustedProxies string
	var requireTOTP bool
	var taskQueueDeadline string
	var tlsCert string
	var tlsKey string
	var pluginDir string
	var pluginTrust string
	var pluginRuntimeDir string
	var pluginBundleCacheDir string
	var pluginRuntimeEnv string
	var runtimeBoltHotStore string
	var masterKeyFile string
	var publicURL string
	var coreDNSVersion string
	var coreDNSURL string
	var coreDNSSHA256 string
	var geoIPLookupURL string
	var agentReleaseRepo string
	var auditHeadWebhookURL string
	var auditHeadWebhookToken string
	var auditHeadInterval time.Duration
	var taskExecDisabled bool
	var approvalAutoRules string
	var printVersion bool
	var printPluginContract string
	pluginRuntimePool, err := bindPluginRuntimePoolFlags(flag.CommandLine, os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	flag.StringVar(&listen, "listen", env("LATTICE_LISTEN", "127.0.0.1:8088"), "listen address")
	flag.StringVar(&dataPath, "data", env("LATTICE_DATA", defaultDataPath()), "state file path")
	flag.StringVar(&webRoot, "web", env("LATTICE_WEB_ROOT", "../lattice-dashboard"), "static dashboard root")
	flag.BoolVar(&secureCookies, "secure-cookies", env("LATTICE_SECURE_COOKIES", "") == "1", "set Secure on session cookies (enables HSTS)")
	flag.BoolVar(&trustProxy, "trust-proxy", env("LATTICE_TRUST_PROXY", "") == "1", "trust CF-Connecting-IP / X-Forwarded-For for client IP (only behind a trusted proxy)")
	flag.StringVar(&trustedProxies, "trusted-proxies", env("LATTICE_TRUSTED_PROXIES", ""), "comma-separated CIDRs or addresses of the reverse proxies whose forwarding headers -trust-proxy believes; empty means loopback plus the private-use and unique-local ranges, a list replaces that default entirely")
	flag.BoolVar(&requireTOTP, "require-totp", env("LATTICE_REQUIRE_TOTP", "") == "1", "require interactive users to enable TOTP before using non-setup APIs")
	flag.StringVar(&taskQueueDeadline, "task-queue-deadline", env("LATTICE_TASK_QUEUE_DEADLINE", ""),
		"how long a task may sit undelivered before the control plane stops offering it (Go duration, e.g. 24h). Empty or 0 never expires.")
	flag.StringVar(&tlsCert, "tls-cert", os.Getenv("LATTICE_TLS_CERT"), "TLS certificate file; enables HTTPS when set with -tls-key")
	flag.StringVar(&tlsKey, "tls-key", os.Getenv("LATTICE_TLS_KEY"), "TLS private key file")
	flag.StringVar(&pluginDir, "plugin-dir", env("LATTICE_PLUGIN_DIR", ""), "directory of installed plugin bundles (empty disables plugins)")
	flag.StringVar(&pluginTrust, "plugin-trust", env("LATTICE_PLUGIN_TRUST", ""), "path to the operator plugin trust policy JSON")
	flag.StringVar(&pluginRuntimeDir, "plugin-runtime-dir", env("LATTICE_PLUGIN_RUNTIME_DIR", ""), "writable dir enabling the Tier-2 system runner (empty keeps the noop runner)")
	flag.StringVar(&pluginBundleCacheDir, "plugin-bundle-cache-dir", env("LATTICE_PLUGIN_BUNDLE_CACHE_DIR", ""), "private content-addressed extraction cache for signed plugin v2 bundles")
	flag.StringVar(&pluginRuntimeEnv, "plugin-runtime-env", env("LATTICE_PLUGIN_RUNTIME_ENV", ""), "comma/space-separated environment variable allowlist forwarded to Tier-2 system plugins")
	flag.StringVar(&runtimeBoltHotStore, "runtime-bolt-hot-store", env("LATTICE_RUNTIME_BOLT_HOT_STORE", ""), "optional bbolt sidecar for high-churn runtime domains (audit, sessions, proxy usage)")
	flag.StringVar(&masterKeyFile, "master-key-file", env("LATTICE_MASTER_KEY_FILE", ""), "path to the at-rest encryption master key file (auto-generated under the data dir if unset)")
	flag.StringVar(&publicURL, "public-url", env("LATTICE_PUBLIC_URL", ""), "externally-reachable base URL (scheme+host), required for OIDC/SSO redirect")
	flag.StringVar(&coreDNSVersion, "coredns-binary-version", env("LATTICE_COREDNS_BINARY_VERSION", ""), "pinned CoreDNS binary version for self-host DNS apply (requires -coredns-binary-url and -coredns-binary-sha256)")
	flag.StringVar(&coreDNSURL, "coredns-binary-url", env("LATTICE_COREDNS_BINARY_URL", ""), "HTTPS URL to a direct CoreDNS executable binary for self-host DNS apply")
	flag.StringVar(&coreDNSSHA256, "coredns-binary-sha256", env("LATTICE_COREDNS_BINARY_SHA256", ""), "SHA-256 hex digest of the CoreDNS executable binary")
	flag.StringVar(&geoIPLookupURL, "geoip-lookup-url", env("LATTICE_GEOIP_LOOKUP_URL", geoip.DefaultLookupURL), "HTTPS GeoIP lookup URL template containing {ip}; set off/none/disabled to disable automatic node geolocation")
	flag.StringVar(&agentReleaseRepo, "agent-release-repo", env("LATTICE_AGENT_RELEASE_REPO", ""), "trusted GitHub owner/repo for official lattice-agent releases")
	flag.StringVar(&auditHeadWebhookURL, "audit-head-webhook-url", env("LATTICE_AUDIT_HEAD_WEBHOOK_URL", ""), "HTTPS webhook URL for off-box audit WAL head shipping (empty disables)")
	flag.StringVar(&auditHeadWebhookToken, "audit-head-webhook-token", env("LATTICE_AUDIT_HEAD_WEBHOOK_TOKEN", ""), "bearer token for -audit-head-webhook-url")
	flag.DurationVar(&auditHeadInterval, "audit-head-interval", envDuration("LATTICE_AUDIT_HEAD_INTERVAL", 15*time.Minute), "audit head webhook shipping interval")
	flag.BoolVar(&taskExecDisabled, "task-exec-disabled", env("LATTICE_TASK_EXEC_DISABLED", "") == "1", "start with the fleet cut-off on: no task, terminal or pushed config reaches a node until it is lifted")
	flag.StringVar(&approvalAutoRules, "approval-auto-rules", env("LATTICE_APPROVAL_AUTO_RULES", ""), "JSON array of approval auto-approve rules (empty keeps approvals fully manual)")
	flag.BoolVar(&printVersion, "version", false, "print lattice-server version and exit")
	flag.StringVar(&printPluginContract, "print-plugin-contract", "", "print registered core-backed RPC contracts as JSON (\"all\" or a plugin ID) and exit")
	flag.Parse()
	if err := plugin.ValidateSystemPoolConfig(*pluginRuntimePool); err != nil {
		log.Fatal(err)
	}
	if printVersion {
		fmt.Printf("lattice-server %s (%s, %s)\n", version, commit, date)
		return
	}
	if printPluginContract != "" {
		memStore, err := store.Open("")
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = memStore.Close() }()
		tmpSrv, err := server.New(server.Options{
			Store:  memStore,
			Logger: log.New(io.Discard, "", 0),
		})
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = tmpSrv.Close(context.Background()) }()
		all := tmpSrv.CorePluginContracts()
		var out any = all
		if printPluginContract != "all" {
			var filtered []server.CorePluginContract
			for _, c := range all {
				if c.PluginID == printPluginContract {
					filtered = append(filtered, c)
				}
			}
			if len(filtered) == 0 {
				fmt.Fprintf(os.Stderr, "no core-backed contract registered for plugin %q\n", printPluginContract)
				os.Exit(2)
			}
			out = filtered[0]
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			log.Fatal(err)
		}
		return
	}
	pluginRuntimeEnvAllowlist, err := parseEnvAllowlist(pluginRuntimeEnv)
	if err != nil {
		log.Fatal(err)
	}
	// Design 30: unset keeps plugin children on the server's uid. The system
	// runner checks the range against this process's own uid and groups.
	pluginUIDs, err := plugin.ParsePluginUIDRange(os.Getenv("LATTICE_PLUGIN_UID_BASE"), os.Getenv("LATTICE_PLUGIN_UID_RANGE"))
	if err != nil {
		log.Fatal(err)
	}

	trustPolicy, err := loadPluginTrust(pluginTrust)
	if err != nil {
		log.Fatal(err)
	}
	if trustPolicy.AllowUnsignedHostRisk {
		log.Printf("WARNING: plugin trust policy sets allow_unsigned_host_risk=true; UNSIGNED host-risk plugins will load. Do not use in production.")
	}
	// The dashboard announces this too (GET /api/plugin-trust), but a server nobody is
	// looking at must still say it. Two independent surfaces, one condition.
	if names := nonOfficialPublishers(trustPolicy); len(names) > 0 {
		log.Printf("WARNING: plugin trust policy trusts non-official publisher(s) %s; bundles signed by them will load. Production trusts only the project publisher.",
			strings.Join(names, ", "))
	}

	dataDir, cutoffFile := "", ""
	if dataPath != "" {
		dataDir = filepath.Dir(dataPath)
		cutoffFile = filepath.Join(dataDir, cutoff.FileName)
	}
	keyRes, err := secret.Resolve(dataDir, masterKeyFile)
	if err != nil {
		log.Fatal(err)
	}
	switch {
	case keyRes.Generated:
		log.Printf("at-rest encryption: generated a new master key at %s (0600) — back this up; losing it makes stored credentials unrecoverable", keyRes.KeyFilePath)
	case !keyRes.Cipher.Enabled():
		log.Printf("WARNING: at-rest encryption is DISABLED; stored credentials (TOTP secrets, API tokens, notify configs) are written in plaintext")
	default:
		log.Printf("at-rest encryption: enabled (key source: %s)", keyRes.Source)
	}
	// Design 30: a plugin whose uid owns a data file or the master key would
	// own the server's secrets, so the drop is not armed over such a file.
	if pluginUIDs != nil {
		if err := pluginUIDs.CheckOwnership(dataDir, keyRes.KeyFilePath); err != nil {
			log.Fatal(err)
		}
	}

	st, err := store.OpenWithCipher(dataPath, keyRes.Cipher)
	if err != nil {
		log.Fatal(err)
	}

	if dataPath != "" {
		if lock, err := lockState(dataPath, false); err != nil {
			log.Printf("WARNING: %v; commands that change the state offline cannot tell that this server runs", err)
		} else {
			defer lock.Close()
		}
	}

	// Task queue deadline. Empty or 0 keeps store-and-forward exactly as it has
	// always behaved: a task waits for its node indefinitely. Set it and the
	// control plane stops offering a task once it has been outstanding this
	// long, and the console reports it expired rather than leaving it looking
	// like work still in progress.
	if d := strings.TrimSpace(taskQueueDeadline); d != "" && d != "0" {
		parsed, err := time.ParseDuration(d)
		if err != nil || parsed < 0 {
			log.Fatalf("invalid -task-queue-deadline %q: want a non-negative Go duration such as 24h", d)
		}
		st.SetTaskQueueDeadline(parsed)
		log.Printf("task queue deadline: %s (undelivered tasks older than this are withdrawn)", parsed)
	}
	defer func() {
		// Close writes report clocks still held in memory; a failure loses only
		// their freshness, but it should not pass silently.
		if err := st.Close(); err != nil {
			log.Printf("store close: %v", err)
		}
	}()
	if runtimeBoltHotStore != "" {
		if err := st.EnableRuntimeBoltHotStore(runtimeBoltHotStore); err != nil {
			log.Fatal(err)
		}
		log.Printf("runtime bbolt hot store: %s (audit/session/proxy hot domains)", runtimeBoltHotStore)
	}
	// Open the dedicated bounded log store (logs.db) beside the state file, with
	// the same at-rest cipher. In-memory mode (no dataPath) disables ingestion.
	var logStore *logstore.Store
	if dataPath != "" {
		logsPath := filepath.Join(dataDir, "logs.db")
		logStore, err = logstore.Open(logsPath, keyRes.Cipher, logstore.EnvMaxSourceBytes(os.Getenv("LATTICE_LOG_MAX_SOURCE_BYTES")))
		if err != nil {
			log.Fatal(err)
		}
		defer logStore.Close()
		if keyRes.Cipher.Enabled() {
			log.Printf("log store: %s (encrypted at rest)", logsPath)
		} else {
			log.Printf("log store: %s (PLAINTEXT — logs may contain secrets; set a master key to encrypt)", logsPath)
		}
	}
	// Open the sing-box connection trace store (trace.db) beside the log store,
	// with the same at-rest cipher. In-memory mode disables tracing entirely,
	// which the endpoints report as 503 rather than as an empty result.
	var traceStore *tracestore.Store
	if dataPath != "" {
		tracePath := filepath.Join(dataDir, "trace.db")
		traceStore, err = tracestore.Open(tracePath, keyRes.Cipher, tracestore.Options{})
		if err != nil {
			log.Fatal(err)
		}
		defer traceStore.Close()
		if keyRes.Cipher.Enabled() {
			log.Printf("trace store: %s (sealed columns encrypted at rest)", tracePath)
		} else {
			log.Printf("trace store: %s (PLAINTEXT — connection metadata includes destination hosts; set a master key to encrypt)", tracePath)
		}
	}
	// Open the rebuildable fact-graph read projection (graph.db, Design 34)
	// beside trace.db. Because every row is derived or resent by agents, it
	// carries no secret material and needs no separate backup path.
	var graphStore *graph.Store
	if dataPath != "" {
		graphPath := filepath.Join(dataDir, "graph.db")
		graphStore, err = graph.Open(graphPath, nil)
		if err != nil {
			log.Fatal(err)
		}
		defer graphStore.Close()
		log.Printf("graph store: %s (WAL mode, rebuildable projection)", graphPath)
	}
	// Open the self-monitoring history (metrics.db) beside the state file.
	// In-memory mode keeps no history.
	var selfMonitor server.SelfMonitorOptions
	if dataPath != "" {
		var closeMetrics func()
		selfMonitor, closeMetrics, err = openSelfMonitor(dataDir, dataPath, runtimeBoltHotStore, os.LookupEnv, time.Now(), log.Printf)
		if err != nil {
			log.Fatal(err)
		}
		defer closeMetrics()
	}
	geoResolver, err := geoip.NewHTTPResolver(geoIPLookupURL)
	if err != nil {
		log.Fatal(err)
	}
	if geoResolver != nil {
		log.Printf("geoip lookup: enabled")
	} else {
		log.Printf("geoip lookup: disabled")
	}
	trustLine, err := describeClientIPTrust(trustProxy, trustedProxies)
	if err != nil {
		log.Fatal(err)
	}
	log.Print(trustLine)
	app, err := server.New(server.Options{
		Store:         st,
		LogStore:      logStore,
		TraceStore:    traceStore,
		GraphStore:    graphStore,
		SelfMonitor:   selfMonitor,
		Names:         server.NamesOptions{TokenFile: os.Getenv("LATTICE_CLOUDFLARE_TOKEN_FILE"), DataDir: dataDir, Cipher: keyRes.Cipher},
		WebFS:         os.DirFS(webRoot),
		AdminUsername: os.Getenv("LATTICE_ADMIN_USERNAME"),
		AdminPassword: os.Getenv("LATTICE_ADMIN_PASSWORD"),
		Build: server.BuildInfo{
			ServerVersion:  version,
			ServerCommit:   commit,
			ServerDate:     date,
			DashboardRef:   os.Getenv("LATTICE_DASHBOARD_COMMIT"),
			DashboardBuilt: os.Getenv("LATTICE_DASHBOARD_BUILT_AT"),
		},
		SecureCookies:        secureCookies,
		TrustProxy:           trustProxy,
		TrustedProxies:       server.SplitTrustedProxies(trustedProxies),
		RequireTOTP:          requireTOTP,
		PluginDir:            pluginDir,
		PluginBundleCacheDir: pluginBundleCacheDir,
		PluginRuntimeDir:     pluginRuntimeDir,
		PluginRuntimeEnv:     pluginRuntimeEnvAllowlist,
		PluginRuntimePool:    pluginRuntimePool,
		PluginUIDs:           pluginUIDs,
		PluginTrust:          trustPolicy,
		PublicURL:            publicURL,
		ProbeSocket:          os.Getenv("LATTICE_PROBE_SOCKET"),
		MetricsToken:         os.Getenv("LATTICE_METRICS_TOKEN"),
		CoreDNSBinary:        selfdns.CoreDNSBinarySource{Version: coreDNSVersion, URL: coreDNSURL, SHA256: coreDNSSHA256},
		GeoResolver:          geoResolver,
		AgentReleaseRepo:     agentReleaseRepo,
		AuditHeadShipping: server.AuditHeadShippingOptions{
			URL:         auditHeadWebhookURL,
			BearerToken: auditHeadWebhookToken,
			Interval:    auditHeadInterval,
		},
		TaskExecutionDisabled: taskExecDisabled,
		CutoffFile:            cutoffFile,
		ApprovalAutoRules:     approvalAutoRules,
		Logger:                log.Default(),
	})
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Addr:              listen,
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	serve := srv.ListenAndServe
	if tlsCert != "" && tlsKey != "" {
		log.Printf("lattice-server listening on https://%s (data=%s, web=%s)", listen, dataPath, webRoot)
		serve = func() error { return srv.ListenAndServeTLS(tlsCert, tlsKey) }
	} else if !secureCookies {
		log.Printf("WARNING: serving plain HTTP without -secure-cookies; terminate TLS at a trusted proxy and bind to a private/WireGuard address")
	}
	if tlsCert == "" || tlsKey == "" {
		log.Printf("lattice-server listening on http://%s (data=%s, web=%s)", listen, dataPath, webRoot)
	}
	if err := serveUntilSignal(srv, app, serve); err != nil {
		log.Printf("lattice-server shutdown failed: %v", err)
		os.Exit(1)
	}
}

type runtimeCloser interface{ Close(context.Context) error }

func serveUntilSignal(srv *http.Server, app runtimeCloser, serve func() error) error {
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serveUntilContext(signalCtx, 15*time.Second, srv, app, serve)
}

func serveUntilContext(signalCtx context.Context, shutdownTimeout time.Duration, srv *http.Server, app runtimeCloser, serve func() error) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- serve() }()
	select {
	case err := <-serveErr:
		closeCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		closeDone := make(chan error, 1)
		go func() { closeDone <- app.Close(closeCtx) }()
		select {
		case closeErr := <-closeDone:
			return errors.Join(err, closeErr)
		case <-closeCtx.Done():
			return errors.Join(err, closeCtx.Err(), srv.Close())
		}
	case <-signalCtx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	httpDone := make(chan error, 1)
	runtimeDone := make(chan error, 1)
	go func() { httpDone <- srv.Shutdown(shutdownCtx) }()
	go func() { runtimeDone <- app.Close(shutdownCtx) }()
	var httpErr, runtimeErr error
	for completed := 0; completed < 2; {
		select {
		case httpErr = <-httpDone:
			httpDone = nil
			completed++
		case runtimeErr = <-runtimeDone:
			runtimeDone = nil
			completed++
		case <-shutdownCtx.Done():
			httpErr = errors.Join(httpErr, shutdownCtx.Err(), srv.Close())
			select {
			case err := <-httpDone:
				httpErr = errors.Join(httpErr, err)
			default:
			}
			select {
			case err := <-runtimeDone:
				runtimeErr = errors.Join(runtimeErr, err)
			default:
			}
			select {
			case err := <-serveErr:
				if !errors.Is(err, http.ErrServerClosed) {
					httpErr = errors.Join(httpErr, err)
				}
			default:
			}
			return errors.Join(httpErr, runtimeErr)
		}
	}
	select {
	case serveResult := <-serveErr:
		if errors.Is(serveResult, http.ErrServerClosed) {
			serveResult = nil
		}
		return errors.Join(httpErr, runtimeErr, serveResult)
	case <-shutdownCtx.Done():
		return errors.Join(httpErr, runtimeErr, shutdownCtx.Err(), srv.Close())
	}
}

// defaultDataPath keeps persistent state out of world-writable /tmp by default,
// preferring a per-user state directory. Falls back to the working directory.
func defaultDataPath() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "lattice", "state.json")
	}
	return "lattice-state.json"
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		log.Fatalf("invalid %s duration %q: %v", key, raw, err) // #nosec G706 -- %q quotes the operator's own environment value
	}
	return d
}

// openSelfMonitor opens the self-monitoring history (metrics.db) beside the
// state file: the control plane's process and host, its stores, route groups
// and plugin calls, and the node metrics agents beat in, in fixed tiers that
// bound the file. It holds no secrets and no authority, so it is not
// encrypted, and losing it loses history only. So a file that cannot be read
// (damaged, or from a newer schema after a rollback) is moved aside and a
// fresh one started, and when even that fails the server runs without
// history and the System page says why. Only a malformed
// LATTICE_METRICS_MAX_SERIES, an operator's typo, is an error. The returned
// close func is never nil.
func openSelfMonitor(dataDir, dataPath, hotStorePath string, lookupEnv func(string) (string, bool), now time.Time, logf func(string, ...any)) (server.SelfMonitorOptions, func(), error) {
	noop := func() {}
	maxSeries := 0
	if v, ok := lookupEnv("LATTICE_METRICS_MAX_SERIES"); ok && strings.TrimSpace(v) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 1 {
			return server.SelfMonitorOptions{}, noop, fmt.Errorf("invalid LATTICE_METRICS_MAX_SERIES %q: want a positive integer", v)
		}
		maxSeries = n
	}
	metricsPath := filepath.Join(dataDir, "metrics.db")
	db, rec, err := metricsdb.OpenOrReset(metricsPath, metricsdb.Options{MaxSeries: maxSeries}, now)
	if rec != nil {
		logf("metrics store: %s could not be used (%v); moved it to %s and started a fresh history", metricsPath, rec.Cause, rec.MovedTo)
	}
	if err != nil {
		logf("metrics store: %v; running without self-monitoring history", err)
		return server.SelfMonitorOptions{Unavailable: fmt.Sprintf("metrics.db could not be opened, so this server keeps no history until it restarts with a usable file: %v", err)}, noop, nil
	}
	files := []server.MonitoredFile{
		{Label: "state.json", Path: dataPath},
		{Label: "audit-wal", Path: dataPath + ".audit-wal"},
		{Label: "logs.db", Path: filepath.Join(dataDir, "logs.db")},
		{Label: "trace.db", Path: filepath.Join(dataDir, "trace.db")},
	}
	if hotStorePath != "" {
		files = append(files, server.MonitoredFile{Label: "state-hot.db", Path: hotStorePath})
	}
	st, _ := db.Stats()
	logf("metrics store: %s (%d series of %d; tiers 1m/48h, 5m/14d, 1h/90d, 1d/5y)", metricsPath, st.Series, st.MaxSeries)
	return server.SelfMonitorOptions{DB: db, DataDir: dataDir, Files: files}, func() { _ = db.Close() }, nil
}

func bindPluginRuntimePoolFlags(fs *flag.FlagSet, lookupEnv func(string) (string, bool)) (*plugin.SystemPoolConfig, error) {
	cfg := plugin.SystemPoolConfig{
		Size:         1,
		MaxOverflow:  1,
		StartTimeout: 15 * time.Second,
		MaxUses:      256,
		MaxAge:       time.Hour,
	}
	ints := []struct {
		key string
		dst *int
	}{
		{"LATTICE_PLUGIN_RUNTIME_POOL_SIZE", &cfg.Size},
		{"LATTICE_PLUGIN_RUNTIME_POOL_MAX_OVERFLOW", &cfg.MaxOverflow},
		{"LATTICE_PLUGIN_RUNTIME_WORKER_MAX_USES", &cfg.MaxUses},
	}
	for _, item := range ints {
		if raw, ok := lookupEnv(item.key); ok {
			value, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("invalid %s integer %q: %w", item.key, raw, err)
			}
			*item.dst = value
		}
	}
	durations := []struct {
		key string
		dst *time.Duration
	}{
		{"LATTICE_PLUGIN_RUNTIME_WORKER_START_TIMEOUT", &cfg.StartTimeout},
		{"LATTICE_PLUGIN_RUNTIME_WORKER_MAX_AGE", &cfg.MaxAge},
	}
	for _, item := range durations {
		if raw, ok := lookupEnv(item.key); ok {
			value, err := time.ParseDuration(strings.TrimSpace(raw))
			if err != nil {
				return nil, fmt.Errorf("invalid %s duration %q: %w", item.key, raw, err)
			}
			*item.dst = value
		}
	}
	fs.IntVar(&cfg.Size, "plugin-runtime-pool-size", cfg.Size, "persistent stdio-json-v2 workers per plugin")
	fs.IntVar(&cfg.MaxOverflow, "plugin-runtime-pool-max-overflow", cfg.MaxOverflow, "additional stdio-json-v2 workers allowed while invocations wait")
	fs.DurationVar(&cfg.StartTimeout, "plugin-runtime-worker-start-timeout", cfg.StartTimeout, "timeout for one stdio-json-v2 worker to become ready")
	fs.IntVar(&cfg.MaxUses, "plugin-runtime-worker-max-uses", cfg.MaxUses, "maximum invocations before retiring a stdio-json-v2 worker")
	fs.DurationVar(&cfg.MaxAge, "plugin-runtime-worker-max-age", cfg.MaxAge, "maximum age before retiring a stdio-json-v2 worker")
	return &cfg, nil
}

func parsePluginRuntimePoolConfig(args []string, lookupEnv func(string) (string, bool)) (plugin.SystemPoolConfig, error) {
	fs := flag.NewFlagSet("lattice-server pool", flag.ContinueOnError)
	cfg, err := bindPluginRuntimePoolFlags(fs, lookupEnv)
	if err != nil {
		return plugin.SystemPoolConfig{}, err
	}
	if err := fs.Parse(args); err != nil {
		return plugin.SystemPoolConfig{}, err
	}
	if fs.NArg() != 0 {
		return plugin.SystemPoolConfig{}, fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if err := plugin.ValidateSystemPoolConfig(*cfg); err != nil {
		return plugin.SystemPoolConfig{}, err
	}
	return *cfg, nil
}

func parseEnvAllowlist(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name := strings.TrimSpace(part)
		if name == "" {
			continue
		}
		if !validEnvName(name) {
			return nil, fmt.Errorf("invalid -plugin-runtime-env variable name %q", name)
		}
		if isReservedPluginRuntimeEnv(name) {
			return nil, fmt.Errorf("reserved -plugin-runtime-env variable name %q", name)
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out, nil
}

func isReservedPluginRuntimeEnv(name string) bool {
	switch name {
	case "LATTICE_RUNTIME_PROTOCOL", "LATTICE_RUNTIME_GENERATION", "LATTICE_HOST_RESPONSE_FD":
		return true
	default:
		return false
	}
}

func validEnvName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z':
		case c >= 'a' && c <= 'z':
		case c == '_':
		case i > 0 && c >= '0' && c <= '9':
		default:
			return false
		}
	}
	return name != ""
}

// describeClientIPTrust renders the startup line that states how the client
// address is derived: the socket peer when trust-proxy is off, otherwise the
// exact set of peers whose forwarding headers are believed and where that set
// came from. It parses the set the same way server.New does, so a malformed
// LATTICE_TRUSTED_PROXIES fails here first.
func describeClientIPTrust(trustProxy bool, raw string) (string, error) {
	entries := server.SplitTrustedProxies(raw)
	if !trustProxy {
		if len(entries) > 0 {
			return "WARNING: LATTICE_TRUSTED_PROXIES is ignored without LATTICE_TRUST_PROXY=1; the socket peer address is the client address", nil
		}
		return "trust-proxy: off; the socket peer address is the client address", nil
	}
	set, err := server.EffectiveTrustedProxies(entries)
	if err != nil {
		return "", err
	}
	names := make([]string, len(set))
	for i, p := range set {
		names[i] = p.String()
	}
	source := "default"
	if len(entries) > 0 {
		source = "LATTICE_TRUSTED_PROXIES"
	}
	return fmt.Sprintf("trust-proxy: forwarding headers believed only from peers in %s (%s)", strings.Join(names, ", "), source), nil
}

// loadPluginTrust reads the operator plugin trust policy. An empty path yields
// the fail-closed zero policy (host-risk plugins require a trusted signature).
func loadPluginTrust(path string) (plugin.TrustPolicy, error) {
	if path == "" {
		return plugin.TrustPolicy{}, nil
	}
	data, err := os.ReadFile(path) // #nosec G304 -- the trust policy path is the operator's flag
	if err != nil {
		return plugin.TrustPolicy{}, fmt.Errorf("read plugin trust policy: %w", err)
	}
	return plugin.ParseTrustPolicyJSON(data)
}

// nonOfficialPublishers lists trusted publishers other than the project's own, by NAME.
// Key material never appears in a log line, the same rule the trust endpoint follows.
func nonOfficialPublishers(policy plugin.TrustPolicy) []string {
	var names []string
	for name := range policy.TrustedPublishers {
		if name != "latticenet" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

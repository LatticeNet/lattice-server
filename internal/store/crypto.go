package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/auth"
	"github.com/LatticeNet/lattice-server/internal/secret"
)

// This file is the single boundary where persisted credentials are encrypted on
// save and decrypted on load. The in-memory State always holds plaintext, so
// every other code path (handlers, providers, workers) is unaware encryption
// exists.
//
// The encrypted set is deliberately limited to *reversible* credentials. One-way
// hashes already safe at rest are intentionally left untouched:
//   - model.User.PasswordHash, RecoveryCodeHashes
//   - model.Token.TokenHash, model.Node.TokenHash
//
// Encrypted fields:
//   - model.User.TOTPSecret            2FA shared secret (reversible → 2FA bypass if leaked)
//   - auth.Session.ID/CSRFToken        active login bearer material
//   - auth.TOTPChallenge.ID            pending 2FA challenge bearer material
//   - model.DDNSProfile.CFAPIToken     Cloudflare API token
//   - model.DDNSProfile.WebhookHeaders may carry Authorization headers
//   - model.DNSDeployment.CFAPIToken   Cloudflare API token for self-hosted DNS
//   - model.NotifyChannel.Config[*]    bot tokens, SMTP passwords, webhook secrets
//   - model.OIDCProvider.ClientSecret  OAuth2 client secret for SSO
//   - auth.OIDCAuthState.State/CodeVerifier short-lived OAuth2 state + PKCE verifier
//   - model.MachineProfile.ConsoleURL/DetailURL operator console/detail links
//   - model.ProxyInbound.RealityPrivateKey REALITY server private key
//   - model.ProxyUser.UUID/Password/SubToken subscriber credentials and subscription bearer token
//   - model.Task.Script                 node-executed script body; may carry generated deployment secrets
//   - BeaconTarget.Key                  a node's beacon target key (design 29 D3)
//   - ServiceLedger, as a whole         no credential, but where every service listens (design 35 D7)
//
// When adding a new persisted credential, encrypt it here AND extend
// stateHasEnvelope so the lost-key guard stays accurate.

// encryptedState returns a shallow copy of st in which the secret-bearing maps
// are replaced by deep copies with their secret fields encrypted. The input is
// never mutated, so the live in-memory state stays plaintext. A disabled cipher
// returns st unchanged.
func encryptedState(st State, c secret.Cipher) (State, error) {
	if !c.Enabled() {
		return st, nil
	}
	out := st // shallow copy; non-secret maps/slices stay shared by reference

	users := make(map[string]model.User, len(st.Users))
	for id, u := range st.Users {
		enc, err := encryptUserRecord(id, u, c)
		if err != nil {
			return State{}, err
		}
		users[id] = enc
	}
	out.Users = users

	sessions := make(map[string]auth.Session, len(st.Sessions))
	for id, sess := range st.Sessions {
		rid := recordID(id, sess.ID)
		if rid == "" {
			return State{}, fmt.Errorf("session %q has empty id; refusing to write a colliding opaque key", id)
		}
		enc, err := encryptSessionRecord(id, sess, c)
		if err != nil {
			return State{}, err
		}
		sessions[sessionStorageKey(rid)] = enc
	}
	out.Sessions = sessions

	totpChallenges := make(map[string]auth.TOTPChallenge, len(st.TOTPChallenges))
	for id, challenge := range st.TOTPChallenges {
		rid := recordID(id, challenge.ID)
		if rid == "" {
			return State{}, fmt.Errorf("totp challenge %q has empty id; refusing to write a colliding opaque key", id)
		}
		enc, err := encryptTOTPChallengeRecord(id, challenge, c)
		if err != nil {
			return State{}, err
		}
		totpChallenges[totpChallengeStorageKey(rid)] = enc
	}
	out.TOTPChallenges = totpChallenges

	ddns := make(map[string]model.DDNSProfile, len(st.DDNS))
	for id, d := range st.DDNS {
		enc, err := encryptDDNSRecord(id, d, c)
		if err != nil {
			return State{}, err
		}
		ddns[id] = enc
	}
	out.DDNS = ddns

	pluginSecrets := make(map[string]model.KVEntry, len(st.PluginSecrets))
	for id, e := range st.PluginSecrets {
		enc, err := encryptPluginSecretRecord(id, e, c)
		if err != nil {
			return State{}, err
		}
		pluginSecrets[id] = enc
	}
	out.PluginSecrets = pluginSecrets

	vpnUserSecrets := make(map[string]VpnUserSecretRecord, len(st.VpnUserSecrets))
	for id, record := range st.VpnUserSecrets {
		enc, err := encryptVpnUserSecretRecord(id, record, c)
		if err != nil {
			return State{}, err
		}
		vpnUserSecrets[id] = enc
	}
	out.VpnUserSecrets = vpnUserSecrets

	if st.Beacon != nil {
		reg := cloneBeaconRegistry(st.Beacon)
		for id, t := range reg.Targets {
			if t.Key == "" {
				continue
			}
			key, err := c.Encrypt(t.Key)
			if err != nil {
				return State{}, fmt.Errorf("encrypt beacon key of node %s: %w", id, err)
			}
			t.Key = key
			reg.Targets[id] = t
		}
		out.Beacon = reg
	}

	managedLineSecrets := make(map[string]ManagedLineSecretRecord, len(st.ManagedLineSecrets))
	for id, record := range st.ManagedLineSecrets {
		key, err := c.Encrypt(record.RealityPrivateKey)
		if err != nil {
			return State{}, fmt.Errorf("encrypt managed line %s reality private key: %w", id, err)
		}
		record.RealityPrivateKey = key
		managedLineSecrets[id] = record
	}
	out.ManagedLineSecrets = managedLineSecrets

	dnsDeployments := make(map[string]model.DNSDeployment, len(st.DNSDeployments))
	for id, d := range st.DNSDeployments {
		enc, err := encryptDNSDeploymentRecord(id, d, c)
		if err != nil {
			return State{}, err
		}
		dnsDeployments[id] = enc
	}
	out.DNSDeployments = dnsDeployments

	notify := make(map[string]model.NotifyChannel, len(st.NotifyChannels))
	for id, n := range st.NotifyChannels {
		enc, err := encryptNotifyRecord(id, n, c)
		if err != nil {
			return State{}, err
		}
		notify[id] = enc
	}
	out.NotifyChannels = notify

	monitors := make(map[string]model.Monitor, len(st.Monitors))
	for id, m := range st.Monitors {
		enc, err := encryptMonitorRecord(id, m, c)
		if err != nil {
			return State{}, err
		}
		monitors[id] = enc
	}
	out.Monitors = monitors

	if st.CheckDefinitions != nil {
		defs := make(map[string]model.CheckDefinition, len(st.CheckDefinitions))
		for id, d := range st.CheckDefinitions {
			headers, err := encryptSecretHeaders("check definition "+id, d.Headers, c)
			if err != nil {
				return State{}, err
			}
			d.Headers = headers
			defs[id] = d
		}
		out.CheckDefinitions = defs
	}

	providers := make(map[string]model.OIDCProvider, len(st.OIDCProviders))
	for id, p := range st.OIDCProviders {
		enc, err := encryptOIDCProviderRecord(id, p, c)
		if err != nil {
			return State{}, err
		}
		providers[id] = enc
	}
	out.OIDCProviders = providers

	machines := make(map[string]model.MachineProfile, len(st.MachineProfiles))
	for id, p := range st.MachineProfiles {
		enc, err := encryptMachineProfileRecord(id, p, c)
		if err != nil {
			return State{}, err
		}
		machines[id] = enc
	}
	out.MachineProfiles = machines

	proxyInbounds := make(map[string]model.ProxyInbound, len(st.ProxyInbounds))
	for id, in := range st.ProxyInbounds {
		enc, err := encryptProxyInboundRecord(id, in, c)
		if err != nil {
			return State{}, err
		}
		proxyInbounds[id] = enc
	}
	out.ProxyInbounds = proxyInbounds

	proxyUsers := make(map[string]model.ProxyUser, len(st.ProxyUsers))
	for id, u := range st.ProxyUsers {
		enc, err := encryptProxyUserRecord(id, u, c)
		if err != nil {
			return State{}, err
		}
		proxyUsers[id] = enc
	}
	out.ProxyUsers = proxyUsers

	subscriptionShares := make(map[string]model.SubscriptionShare, len(st.SubscriptionShares))
	for id, share := range st.SubscriptionShares {
		enc, err := encryptSubscriptionShareRecord(id, share, c)
		if err != nil {
			return State{}, err
		}
		subscriptionShares[id] = enc
	}
	out.SubscriptionShares = subscriptionShares

	subscriptionSnapshots := make(map[string]model.SubscriptionSnapshot, len(st.SubscriptionSnapshots))
	for id, snapshot := range st.SubscriptionSnapshots {
		enc, err := encryptSubscriptionSnapshotRecord(id, snapshot, c)
		if err != nil {
			return State{}, err
		}
		subscriptionSnapshots[id] = enc
	}
	out.SubscriptionSnapshots = subscriptionSnapshots

	oidcAuthStates := make(map[string]auth.OIDCAuthState, len(st.OIDCAuthStates))
	for id, authState := range st.OIDCAuthStates {
		rid := recordID(id, authState.State)
		if rid == "" {
			return State{}, fmt.Errorf("oidc auth state %q has empty state; refusing to write a colliding opaque key", id)
		}
		enc, err := encryptOIDCAuthStateRecord(id, authState, c)
		if err != nil {
			return State{}, err
		}
		oidcAuthStates[oidcAuthStateStorageKey(rid)] = enc
	}
	out.OIDCAuthStates = oidcAuthStates

	tasks := make(map[string]model.Task, len(st.Tasks))
	for id, task := range st.Tasks {
		enc, err := encryptTaskRecord(id, task, c)
		if err != nil {
			return State{}, err
		}
		tasks[id] = enc
	}
	out.Tasks = tasks
	if st.WitnessLeaseSeed != "" {
		encSeed, err := c.Encrypt(st.WitnessLeaseSeed)
		if err != nil {
			return State{}, fmt.Errorf("encrypt witness lease seed: %w", err)
		}
		out.WitnessLeaseSeed = encSeed
	}
	if !st.ServiceLedger.empty() {
		sealed, err := sealServiceLedger(st.ServiceLedger, c)
		if err != nil {
			return State{}, err
		}
		out.SealedServiceLedger, out.ServiceLedger = sealed, ServiceLedger{}
	}

	return out, nil
}

// decryptState decrypts the secret fields of st in place. It runs once after
// load. A decryption error is fatal (wrong key / tampered file): the caller must
// stop startup rather than silently serve corrupt credentials.
//
// With a disabled cipher, encountering an existing envelope means the state was
// encrypted under a key that is no longer configured; that is reported as an
// error instead of corrupting the value into the raw envelope string.
func decryptState(st *State, c secret.Cipher) error {
	for id, snapshot := range st.SubscriptionSnapshots {
		if err := rejectMalformedSecretEnvelope(snapshot.Raw); err != nil {
			return fmt.Errorf("decrypt subscription snapshot %s raw: %w", id, err)
		}
	}
	for id, share := range st.SubscriptionShares {
		if err := rejectMalformedSecretEnvelope(share.Token); err != nil {
			return fmt.Errorf("decrypt subscription share %s token: %w", id, err)
		}
	}
	if !c.Enabled() {
		if stateHasEnvelope(st) {
			return fmt.Errorf("state contains encrypted secrets but no master key is configured (set %s or %s)",
				secret.EnvMasterKey, secret.EnvMasterKeyFile)
		}
		normalizeAuthMapKeys(st)
		return nil
	}

	// Build fresh maps rather than mutating in place while ranging. The keys are
	// unchanged here so in-place writes are technically safe, but the re-keyed
	// auth maps below already use the fresh-map form; doing it uniformly removes
	// a fragile pattern that would silently break if a key were ever derived.
	users := make(map[string]model.User, len(st.Users))
	for id, u := range st.Users {
		dec, err := decryptUserRecord(id, u, c)
		if err != nil {
			return err
		}
		users[id] = dec
	}
	st.Users = users

	sessions := make(map[string]auth.Session, len(st.Sessions))
	for id, sess := range st.Sessions {
		dec, err := decryptSessionRecord(id, sess, c)
		if err != nil {
			return err
		}
		sessions[recordID(id, dec.ID)] = dec
	}
	st.Sessions = sessions

	totpChallenges := make(map[string]auth.TOTPChallenge, len(st.TOTPChallenges))
	for id, challenge := range st.TOTPChallenges {
		dec, err := decryptTOTPChallengeRecord(id, challenge, c)
		if err != nil {
			return err
		}
		totpChallenges[recordID(id, dec.ID)] = dec
	}
	st.TOTPChallenges = totpChallenges

	ddns := make(map[string]model.DDNSProfile, len(st.DDNS))
	for id, d := range st.DDNS {
		dec, err := decryptDDNSRecord(id, d, c)
		if err != nil {
			return err
		}
		ddns[id] = dec
	}
	st.DDNS = ddns

	pluginSecrets := make(map[string]model.KVEntry, len(st.PluginSecrets))
	for id, e := range st.PluginSecrets {
		dec, err := decryptPluginSecretRecord(id, e, c)
		if err != nil {
			return err
		}
		pluginSecrets[id] = dec
	}
	st.PluginSecrets = pluginSecrets

	vpnUserSecrets := make(map[string]VpnUserSecretRecord, len(st.VpnUserSecrets))
	for id, record := range st.VpnUserSecrets {
		dec, err := decryptVpnUserSecretRecord(id, record, c)
		if err != nil {
			return err
		}
		vpnUserSecrets[id] = dec
	}
	st.VpnUserSecrets = vpnUserSecrets

	if st.Beacon != nil {
		for id, t := range st.Beacon.Targets {
			if t.Key == "" {
				continue
			}
			if !c.Enabled() && secret.IsEnvelope(t.Key) {
				return lostMasterKeyError()
			}
			key, err := c.Decrypt(t.Key)
			if err != nil {
				return fmt.Errorf("decrypt beacon key of node %s: %w", id, err)
			}
			t.Key = key
			st.Beacon.Targets[id] = t
		}
	}

	managedLineSecrets := make(map[string]ManagedLineSecretRecord, len(st.ManagedLineSecrets))
	for id, record := range st.ManagedLineSecrets {
		if !c.Enabled() && secret.IsEnvelope(record.RealityPrivateKey) {
			return lostMasterKeyError()
		}
		key, err := c.Decrypt(record.RealityPrivateKey)
		if err != nil {
			return fmt.Errorf("decrypt managed line %s reality private key: %w", id, err)
		}
		record.RealityPrivateKey = key
		managedLineSecrets[id] = record
	}
	st.ManagedLineSecrets = managedLineSecrets

	dnsDeployments := make(map[string]model.DNSDeployment, len(st.DNSDeployments))
	for id, d := range st.DNSDeployments {
		dec, err := decryptDNSDeploymentRecord(id, d, c)
		if err != nil {
			return err
		}
		dnsDeployments[id] = dec
	}
	st.DNSDeployments = dnsDeployments

	notify := make(map[string]model.NotifyChannel, len(st.NotifyChannels))
	for id, n := range st.NotifyChannels {
		dec, err := decryptNotifyRecord(id, n, c)
		if err != nil {
			return err
		}
		notify[id] = dec
	}
	st.NotifyChannels = notify

	if st.Monitors != nil {
		monitors := make(map[string]model.Monitor, len(st.Monitors))
		for id, m := range st.Monitors {
			dec, err := decryptMonitorRecord(id, m, c)
			if err != nil {
				return err
			}
			monitors[id] = dec
		}
		st.Monitors = monitors
	}

	if st.CheckDefinitions != nil {
		defs := make(map[string]model.CheckDefinition, len(st.CheckDefinitions))
		for id, d := range st.CheckDefinitions {
			headers, err := decryptSecretHeaders("check definition "+id, d.Headers, c)
			if err != nil {
				return err
			}
			d.Headers = headers
			defs[id] = d
		}
		st.CheckDefinitions = defs
	}

	providers := make(map[string]model.OIDCProvider, len(st.OIDCProviders))
	for id, p := range st.OIDCProviders {
		dec, err := decryptOIDCProviderRecord(id, p, c)
		if err != nil {
			return err
		}
		providers[id] = dec
	}
	st.OIDCProviders = providers

	machines := make(map[string]model.MachineProfile, len(st.MachineProfiles))
	for id, p := range st.MachineProfiles {
		dec, err := decryptMachineProfileRecord(id, p, c)
		if err != nil {
			return err
		}
		machines[id] = dec
	}
	st.MachineProfiles = machines

	proxyInbounds := make(map[string]model.ProxyInbound, len(st.ProxyInbounds))
	for id, in := range st.ProxyInbounds {
		dec, err := decryptProxyInboundRecord(id, in, c)
		if err != nil {
			return err
		}
		proxyInbounds[id] = dec
	}
	st.ProxyInbounds = proxyInbounds

	proxyUsers := make(map[string]model.ProxyUser, len(st.ProxyUsers))
	for id, u := range st.ProxyUsers {
		dec, err := decryptProxyUserRecord(id, u, c)
		if err != nil {
			return err
		}
		proxyUsers[id] = dec
	}
	st.ProxyUsers = proxyUsers

	subscriptionShares := make(map[string]model.SubscriptionShare, len(st.SubscriptionShares))
	for id, share := range st.SubscriptionShares {
		dec, err := decryptSubscriptionShareRecord(id, share, c)
		if err != nil {
			return err
		}
		subscriptionShares[id] = dec
	}
	st.SubscriptionShares = subscriptionShares

	subscriptionSnapshots := make(map[string]model.SubscriptionSnapshot, len(st.SubscriptionSnapshots))
	for id, snapshot := range st.SubscriptionSnapshots {
		dec, err := decryptSubscriptionSnapshotRecord(id, snapshot, c)
		if err != nil {
			return err
		}
		subscriptionSnapshots[id] = dec
	}
	st.SubscriptionSnapshots = subscriptionSnapshots

	oidcAuthStates := make(map[string]auth.OIDCAuthState, len(st.OIDCAuthStates))
	for id, authState := range st.OIDCAuthStates {
		dec, err := decryptOIDCAuthStateRecord(id, authState, c)
		if err != nil {
			return err
		}
		oidcAuthStates[recordID(id, dec.State)] = dec
	}
	st.OIDCAuthStates = oidcAuthStates

	tasks := make(map[string]model.Task, len(st.Tasks))
	for id, task := range st.Tasks {
		dec, err := decryptTaskRecord(id, task, c)
		if err != nil {
			return err
		}
		tasks[id] = dec
	}
	st.Tasks = tasks
	if st.WitnessLeaseSeed != "" {
		decSeed, err := c.Decrypt(st.WitnessLeaseSeed)
		if err != nil {
			return fmt.Errorf("decrypt witness lease seed: %w", err)
		}
		st.WitnessLeaseSeed = decSeed
	}
	if st.SealedServiceLedger != "" {
		ledger, err := openServiceLedger(st.SealedServiceLedger, c)
		if err != nil {
			return err
		}
		st.ServiceLedger, st.SealedServiceLedger = ledger, ""
	}

	return nil
}

// stateHasEnvelope reports whether any encrypted secret-bearing field is present.
// Used by the disabled-cipher guard to distinguish "all plaintext, fine" from
// "encrypted but the key is gone".
func stateHasEnvelope(st *State) bool {
	for _, u := range st.Users {
		if secret.IsEnvelope(u.TOTPSecret) {
			return true
		}
	}
	for _, sess := range st.Sessions {
		if secret.IsEnvelope(sess.ID) || secret.IsEnvelope(sess.CSRFToken) {
			return true
		}
	}
	for _, challenge := range st.TOTPChallenges {
		if secret.IsEnvelope(challenge.ID) {
			return true
		}
	}
	if secret.IsEnvelope(st.WitnessLeaseSeed) || st.SealedServiceLedger != "" {
		return true
	}
	for _, e := range st.PluginSecrets {
		if secret.IsEnvelope(e.Value) {
			return true
		}
	}
	for _, record := range st.VpnUserSecrets {
		if secret.IsEnvelope(record.SubID) {
			return true
		}
		for _, credential := range record.Credentials {
			if secret.IsEnvelope(credential.UUID) || secret.IsEnvelope(credential.Password) {
				return true
			}
		}
	}
	for _, record := range st.ManagedLineSecrets {
		if secret.IsEnvelope(record.RealityPrivateKey) {
			return true
		}
	}
	if st.Beacon != nil {
		for _, t := range st.Beacon.Targets {
			if secret.IsEnvelope(t.Key) {
				return true
			}
		}
	}
	for _, d := range st.DDNS {
		if secret.IsEnvelope(d.CFAPIToken) || secret.IsEnvelope(d.WebhookHeaders) {
			return true
		}
	}
	for _, d := range st.DNSDeployments {
		if secret.IsEnvelope(d.CFAPIToken) {
			return true
		}
	}
	for _, n := range st.NotifyChannels {
		for _, v := range n.Config {
			if secret.IsEnvelope(v) {
				return true
			}
		}
	}
	for _, m := range st.Monitors {
		for _, h := range m.Headers {
			if h.Secret && secret.IsEnvelope(h.Value) {
				return true
			}
		}
	}
	for _, d := range st.CheckDefinitions {
		for _, h := range d.Headers {
			if h.Secret && secret.IsEnvelope(h.Value) {
				return true
			}
		}
	}
	for _, p := range st.OIDCProviders {
		if secret.IsEnvelope(p.ClientSecret) {
			return true
		}
	}
	for _, p := range st.MachineProfiles {
		if secret.IsEnvelope(p.ConsoleURL) || secret.IsEnvelope(p.DetailURL) {
			return true
		}
	}
	for _, in := range st.ProxyInbounds {
		if secret.IsEnvelope(in.RealityPrivateKey) {
			return true
		}
	}
	for _, u := range st.ProxyUsers {
		if secret.IsEnvelope(u.UUID) || secret.IsEnvelope(u.Password) || secret.IsEnvelope(u.SubToken) {
			return true
		}
	}
	for _, snapshot := range st.SubscriptionSnapshots {
		if secret.IsEnvelope(snapshot.Raw) {
			return true
		}
	}
	for _, share := range st.SubscriptionShares {
		if secret.IsEnvelope(share.Token) {
			return true
		}
	}
	for _, authState := range st.OIDCAuthStates {
		if secret.IsEnvelope(authState.State) || secret.IsEnvelope(authState.CodeVerifier) {
			return true
		}
	}
	for _, task := range st.Tasks {
		if secret.IsEnvelope(task.Script) {
			return true
		}
	}
	return false
}

func normalizeAuthMapKeys(st *State) {
	sessions := make(map[string]auth.Session, len(st.Sessions))
	for id, sess := range st.Sessions {
		sessions[recordID(id, sess.ID)] = sess
	}
	st.Sessions = sessions

	totpChallenges := make(map[string]auth.TOTPChallenge, len(st.TOTPChallenges))
	for id, challenge := range st.TOTPChallenges {
		totpChallenges[recordID(id, challenge.ID)] = challenge
	}
	st.TOTPChallenges = totpChallenges

	oidcAuthStates := make(map[string]auth.OIDCAuthState, len(st.OIDCAuthStates))
	for id, authState := range st.OIDCAuthStates {
		oidcAuthStates[recordID(id, authState.State)] = authState
	}
	st.OIDCAuthStates = oidcAuthStates
}

// The encrypt*Record / decrypt*Record helpers below are the per-record crypto
// boundary. They are used by BOTH backends:
//   - the JSON store, via encryptedState/decryptState (which short-circuit the
//     disabled-cipher case in decryptState before reaching these), and
//   - the bbolt store, which calls them directly per record.
// The `if !c.Enabled() && IsEnvelope(...)` guard in each decrypt*Record is
// therefore the authoritative fail-closed point for the bbolt path (it is
// unreachable from the JSON path, which guards earlier) — do not remove it.

func encryptUserRecord(id string, u model.User, c secret.Cipher) (model.User, error) {
	enc, err := c.Encrypt(u.TOTPSecret)
	if err != nil {
		return model.User{}, fmt.Errorf("encrypt user %s totp secret: %w", id, err)
	}
	u.TOTPSecret = enc
	return u, nil
}

func decryptUserRecord(id string, u model.User, c secret.Cipher) (model.User, error) {
	if !c.Enabled() && secret.IsEnvelope(u.TOTPSecret) {
		return model.User{}, lostMasterKeyError()
	}
	dec, err := c.Decrypt(u.TOTPSecret)
	if err != nil {
		return model.User{}, fmt.Errorf("decrypt user %s totp secret: %w", id, err)
	}
	u.TOTPSecret = dec
	return u, nil
}

func encryptSessionRecord(id string, sess auth.Session, c secret.Cipher) (auth.Session, error) {
	encID, err := c.Encrypt(sess.ID)
	if err != nil {
		return auth.Session{}, fmt.Errorf("encrypt session %s id: %w", id, err)
	}
	encCSRF, err := c.Encrypt(sess.CSRFToken)
	if err != nil {
		return auth.Session{}, fmt.Errorf("encrypt session %s csrf token: %w", id, err)
	}
	sess.ID = encID
	sess.CSRFToken = encCSRF
	return sess, nil
}

func decryptSessionRecord(id string, sess auth.Session, c secret.Cipher) (auth.Session, error) {
	if !c.Enabled() && (secret.IsEnvelope(sess.ID) || secret.IsEnvelope(sess.CSRFToken)) {
		return auth.Session{}, lostMasterKeyError()
	}
	decID, err := c.Decrypt(sess.ID)
	if err != nil {
		return auth.Session{}, fmt.Errorf("decrypt session %s id: %w", id, err)
	}
	decCSRF, err := c.Decrypt(sess.CSRFToken)
	if err != nil {
		return auth.Session{}, fmt.Errorf("decrypt session %s csrf token: %w", id, err)
	}
	sess.ID = decID
	sess.CSRFToken = decCSRF
	return sess, nil
}

func encryptTOTPChallengeRecord(id string, challenge auth.TOTPChallenge, c secret.Cipher) (auth.TOTPChallenge, error) {
	enc, err := c.Encrypt(challenge.ID)
	if err != nil {
		return auth.TOTPChallenge{}, fmt.Errorf("encrypt totp challenge %s id: %w", id, err)
	}
	challenge.ID = enc
	return challenge, nil
}

func decryptTOTPChallengeRecord(id string, challenge auth.TOTPChallenge, c secret.Cipher) (auth.TOTPChallenge, error) {
	if !c.Enabled() && secret.IsEnvelope(challenge.ID) {
		return auth.TOTPChallenge{}, lostMasterKeyError()
	}
	dec, err := c.Decrypt(challenge.ID)
	if err != nil {
		return auth.TOTPChallenge{}, fmt.Errorf("decrypt totp challenge %s id: %w", id, err)
	}
	challenge.ID = dec
	return challenge, nil
}

// encryptPluginSecretRecord is the per-record crypto boundary for the plugin vault
// (spec §9.4). Only the value is sealed: the bucket and key name the secret, they are
// not the secret, and keeping them clear is what lets the store look one up without
// decrypting the whole collection.
func encryptPluginSecretRecord(id string, e model.KVEntry, c secret.Cipher) (model.KVEntry, error) {
	value, err := c.Encrypt(e.Value)
	if err != nil {
		return model.KVEntry{}, fmt.Errorf("encrypt plugin secret %s: %w", id, err)
	}
	e.Value = value
	return e, nil
}

func decryptPluginSecretRecord(id string, e model.KVEntry, c secret.Cipher) (model.KVEntry, error) {
	// Authoritative fail-closed point for the bbolt path, which calls these helpers
	// directly rather than through decryptState. Without it a lost master key would
	// quietly hand the envelope back to a plugin as if it were the secret.
	if !c.Enabled() && secret.IsEnvelope(e.Value) {
		return model.KVEntry{}, lostMasterKeyError()
	}
	value, err := c.Decrypt(e.Value)
	if err != nil {
		return model.KVEntry{}, fmt.Errorf("decrypt plugin secret %s: %w", id, err)
	}
	e.Value = value
	return e, nil
}

func encryptDDNSRecord(id string, d model.DDNSProfile, c secret.Cipher) (model.DDNSProfile, error) {
	tok, err := c.Encrypt(d.CFAPIToken)
	if err != nil {
		return model.DDNSProfile{}, fmt.Errorf("encrypt ddns %s cf token: %w", id, err)
	}
	hdr, err := c.Encrypt(d.WebhookHeaders)
	if err != nil {
		return model.DDNSProfile{}, fmt.Errorf("encrypt ddns %s webhook headers: %w", id, err)
	}
	d.CFAPIToken = tok
	d.WebhookHeaders = hdr
	return d, nil
}

func decryptDDNSRecord(id string, d model.DDNSProfile, c secret.Cipher) (model.DDNSProfile, error) {
	if !c.Enabled() && (secret.IsEnvelope(d.CFAPIToken) || secret.IsEnvelope(d.WebhookHeaders)) {
		return model.DDNSProfile{}, lostMasterKeyError()
	}
	tok, err := c.Decrypt(d.CFAPIToken)
	if err != nil {
		return model.DDNSProfile{}, fmt.Errorf("decrypt ddns %s cf token: %w", id, err)
	}
	hdr, err := c.Decrypt(d.WebhookHeaders)
	if err != nil {
		return model.DDNSProfile{}, fmt.Errorf("decrypt ddns %s webhook headers: %w", id, err)
	}
	d.CFAPIToken = tok
	d.WebhookHeaders = hdr
	return d, nil
}

func encryptDNSDeploymentRecord(id string, d model.DNSDeployment, c secret.Cipher) (model.DNSDeployment, error) {
	tok, err := c.Encrypt(d.CFAPIToken)
	if err != nil {
		return model.DNSDeployment{}, fmt.Errorf("encrypt dns deployment %s cf token: %w", id, err)
	}
	d.CFAPIToken = tok
	return d, nil
}

func decryptDNSDeploymentRecord(id string, d model.DNSDeployment, c secret.Cipher) (model.DNSDeployment, error) {
	if !c.Enabled() && secret.IsEnvelope(d.CFAPIToken) {
		return model.DNSDeployment{}, lostMasterKeyError()
	}
	tok, err := c.Decrypt(d.CFAPIToken)
	if err != nil {
		return model.DNSDeployment{}, fmt.Errorf("decrypt dns deployment %s cf token: %w", id, err)
	}
	d.CFAPIToken = tok
	return d, nil
}

func encryptNotifyRecord(id string, n model.NotifyChannel, c secret.Cipher) (model.NotifyChannel, error) {
	if n.Config != nil {
		cfg := make(map[string]string, len(n.Config))
		for k, v := range n.Config {
			ev, err := c.Encrypt(v)
			if err != nil {
				return model.NotifyChannel{}, fmt.Errorf("encrypt notify %s config[%s]: %w", id, k, err)
			}
			cfg[k] = ev
		}
		n.Config = cfg
	}
	return n, nil
}

// encryptMonitorRecord encrypts the values of an http check's secret
// headers (design 29 D1), as notification channel secrets are. Plain
// headers and every other field stay readable.
func encryptMonitorRecord(id string, m model.Monitor, c secret.Cipher) (model.Monitor, error) {
	if !model.MonitorHasSecrets(m) {
		return m, nil
	}
	headers, err := encryptSecretHeaders("monitor "+id, m.Headers, c)
	if err != nil {
		return model.Monitor{}, err
	}
	m.Headers = headers
	return m, nil
}

func decryptMonitorRecord(id string, m model.Monitor, c secret.Cipher) (model.Monitor, error) {
	if !model.MonitorHasSecrets(m) {
		return m, nil
	}
	headers, err := decryptSecretHeaders("monitor "+id, m.Headers, c)
	if err != nil {
		return model.Monitor{}, err
	}
	m.Headers = headers
	return m, nil
}

// encryptSecretHeaders encrypts the values of the secret headers in a
// copy of headers, for a monitor or a check definition (design 32 D1 keeps
// a definition's secrets as its monitors' are). what names the record in an
// error.
func encryptSecretHeaders(what string, headers []model.MonitorHeader, c secret.Cipher) ([]model.MonitorHeader, error) {
	if len(headers) == 0 {
		return headers, nil
	}
	out := make([]model.MonitorHeader, len(headers))
	for i, h := range headers {
		if h.Secret {
			ev, err := c.Encrypt(h.Value)
			if err != nil {
				return nil, fmt.Errorf("encrypt %s header %s: %w", what, h.Name, err)
			}
			h.Value = ev
		}
		out[i] = h
	}
	return out, nil
}

func decryptSecretHeaders(what string, headers []model.MonitorHeader, c secret.Cipher) ([]model.MonitorHeader, error) {
	if len(headers) == 0 {
		return headers, nil
	}
	out := make([]model.MonitorHeader, len(headers))
	for i, h := range headers {
		if h.Secret {
			if !c.Enabled() && secret.IsEnvelope(h.Value) {
				return nil, lostMasterKeyError()
			}
			dv, err := c.Decrypt(h.Value)
			if err != nil {
				return nil, fmt.Errorf("decrypt %s header %s: %w", what, h.Name, err)
			}
			h.Value = dv
		}
		out[i] = h
	}
	return out, nil
}

func decryptNotifyRecord(id string, n model.NotifyChannel, c secret.Cipher) (model.NotifyChannel, error) {
	if n.Config == nil {
		return n, nil
	}
	cfg := make(map[string]string, len(n.Config))
	for k, v := range n.Config {
		if !c.Enabled() && secret.IsEnvelope(v) {
			return model.NotifyChannel{}, lostMasterKeyError()
		}
		dv, err := c.Decrypt(v)
		if err != nil {
			return model.NotifyChannel{}, fmt.Errorf("decrypt notify %s config[%s]: %w", id, k, err)
		}
		cfg[k] = dv
	}
	n.Config = cfg
	return n, nil
}

func encryptOIDCProviderRecord(id string, p model.OIDCProvider, c secret.Cipher) (model.OIDCProvider, error) {
	sec, err := c.Encrypt(p.ClientSecret)
	if err != nil {
		return model.OIDCProvider{}, fmt.Errorf("encrypt oidc provider %s client secret: %w", id, err)
	}
	p.ClientSecret = sec
	return p, nil
}

func decryptOIDCProviderRecord(id string, p model.OIDCProvider, c secret.Cipher) (model.OIDCProvider, error) {
	if !c.Enabled() && secret.IsEnvelope(p.ClientSecret) {
		return model.OIDCProvider{}, lostMasterKeyError()
	}
	sec, err := c.Decrypt(p.ClientSecret)
	if err != nil {
		return model.OIDCProvider{}, fmt.Errorf("decrypt oidc provider %s client secret: %w", id, err)
	}
	p.ClientSecret = sec
	return p, nil
}

func encryptMachineProfileRecord(id string, p model.MachineProfile, c secret.Cipher) (model.MachineProfile, error) {
	console, err := c.Encrypt(p.ConsoleURL)
	if err != nil {
		return model.MachineProfile{}, fmt.Errorf("encrypt machine profile %s console url: %w", id, err)
	}
	detail, err := c.Encrypt(p.DetailURL)
	if err != nil {
		return model.MachineProfile{}, fmt.Errorf("encrypt machine profile %s detail url: %w", id, err)
	}
	p.ConsoleURL = console
	p.DetailURL = detail
	return p, nil
}

func decryptMachineProfileRecord(id string, p model.MachineProfile, c secret.Cipher) (model.MachineProfile, error) {
	if !c.Enabled() && (secret.IsEnvelope(p.ConsoleURL) || secret.IsEnvelope(p.DetailURL)) {
		return model.MachineProfile{}, lostMasterKeyError()
	}
	console, err := c.Decrypt(p.ConsoleURL)
	if err != nil {
		return model.MachineProfile{}, fmt.Errorf("decrypt machine profile %s console url: %w", id, err)
	}
	detail, err := c.Decrypt(p.DetailURL)
	if err != nil {
		return model.MachineProfile{}, fmt.Errorf("decrypt machine profile %s detail url: %w", id, err)
	}
	p.ConsoleURL = console
	p.DetailURL = detail
	return p, nil
}

func encryptProxyInboundRecord(id string, in model.ProxyInbound, c secret.Cipher) (model.ProxyInbound, error) {
	key, err := c.Encrypt(in.RealityPrivateKey)
	if err != nil {
		return model.ProxyInbound{}, fmt.Errorf("encrypt proxy inbound %s reality private key: %w", id, err)
	}
	in.RealityPrivateKey = key
	return in, nil
}

func decryptProxyInboundRecord(id string, in model.ProxyInbound, c secret.Cipher) (model.ProxyInbound, error) {
	if !c.Enabled() && secret.IsEnvelope(in.RealityPrivateKey) {
		return model.ProxyInbound{}, lostMasterKeyError()
	}
	key, err := c.Decrypt(in.RealityPrivateKey)
	if err != nil {
		return model.ProxyInbound{}, fmt.Errorf("decrypt proxy inbound %s reality private key: %w", id, err)
	}
	in.RealityPrivateKey = key
	return in, nil
}

func encryptProxyUserRecord(id string, u model.ProxyUser, c secret.Cipher) (model.ProxyUser, error) {
	uuid, err := c.Encrypt(u.UUID)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("encrypt proxy user %s uuid: %w", id, err)
	}
	password, err := c.Encrypt(u.Password)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("encrypt proxy user %s password: %w", id, err)
	}
	subToken, err := c.Encrypt(u.SubToken)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("encrypt proxy user %s subscription token: %w", id, err)
	}
	u.UUID = uuid
	u.Password = password
	u.SubToken = subToken
	return u, nil
}

func decryptProxyUserRecord(id string, u model.ProxyUser, c secret.Cipher) (model.ProxyUser, error) {
	if !c.Enabled() && (secret.IsEnvelope(u.UUID) || secret.IsEnvelope(u.Password) || secret.IsEnvelope(u.SubToken)) {
		return model.ProxyUser{}, lostMasterKeyError()
	}
	uuid, err := c.Decrypt(u.UUID)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("decrypt proxy user %s uuid: %w", id, err)
	}
	password, err := c.Decrypt(u.Password)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("decrypt proxy user %s password: %w", id, err)
	}
	subToken, err := c.Decrypt(u.SubToken)
	if err != nil {
		return model.ProxyUser{}, fmt.Errorf("decrypt proxy user %s subscription token: %w", id, err)
	}
	u.UUID = uuid
	u.Password = password
	u.SubToken = subToken
	return u, nil
}

func encryptVpnUserSecretRecord(id string, record VpnUserSecretRecord, c secret.Cipher) (VpnUserSecretRecord, error) {
	out := record
	out.Credentials = append([]VpnUserCredentialSecret(nil), record.Credentials...)
	for i := range out.Credentials {
		uuid, err := c.Encrypt(out.Credentials[i].UUID)
		if err != nil {
			return VpnUserSecretRecord{}, fmt.Errorf("encrypt vpn user %s credential %d uuid: %w", id, i, err)
		}
		password, err := c.Encrypt(out.Credentials[i].Password)
		if err != nil {
			return VpnUserSecretRecord{}, fmt.Errorf("encrypt vpn user %s credential %d password: %w", id, i, err)
		}
		out.Credentials[i].UUID = uuid
		out.Credentials[i].Password = password
	}
	subID, err := c.Encrypt(out.SubID)
	if err != nil {
		return VpnUserSecretRecord{}, fmt.Errorf("encrypt vpn user %s subscription id: %w", id, err)
	}
	out.SubID = subID
	return out, nil
}

func decryptVpnUserSecretRecord(id string, record VpnUserSecretRecord, c secret.Cipher) (VpnUserSecretRecord, error) {
	out := record
	out.Credentials = append([]VpnUserCredentialSecret(nil), record.Credentials...)
	for i := range out.Credentials {
		if !c.Enabled() && (secret.IsEnvelope(out.Credentials[i].UUID) || secret.IsEnvelope(out.Credentials[i].Password)) {
			return VpnUserSecretRecord{}, lostMasterKeyError()
		}
		uuid, err := c.Decrypt(out.Credentials[i].UUID)
		if err != nil {
			return VpnUserSecretRecord{}, fmt.Errorf("decrypt vpn user %s credential %d uuid: %w", id, i, err)
		}
		password, err := c.Decrypt(out.Credentials[i].Password)
		if err != nil {
			return VpnUserSecretRecord{}, fmt.Errorf("decrypt vpn user %s credential %d password: %w", id, i, err)
		}
		out.Credentials[i].UUID = uuid
		out.Credentials[i].Password = password
	}
	if !c.Enabled() && secret.IsEnvelope(out.SubID) {
		return VpnUserSecretRecord{}, lostMasterKeyError()
	}
	subID, err := c.Decrypt(out.SubID)
	if err != nil {
		return VpnUserSecretRecord{}, fmt.Errorf("decrypt vpn user %s subscription id: %w", id, err)
	}
	out.SubID = subID
	return out, nil
}

// encryptSubscriptionShareRecord seals a share's token. The token is a bearer
// credential for an unauthenticated public URL, so it belongs in the same class
// as the proxy-user subscription token sealed above. Slug is deliberately left in
// the clear: it is a label that already appears in reverse-proxy access logs, and
// sealing it would imply a secrecy it does not have.
func encryptSubscriptionShareRecord(id string, share model.SubscriptionShare, c secret.Cipher) (model.SubscriptionShare, error) {
	if share.Token != "" && (c == nil || !c.Enabled()) {
		return model.SubscriptionShare{}, fmt.Errorf("encrypt subscription share %s token: enabled cipher is required", id)
	}
	token, err := c.Encrypt(share.Token)
	if err != nil {
		return model.SubscriptionShare{}, fmt.Errorf("encrypt subscription share %s token: %w", id, err)
	}
	share.Token = token
	return share, nil
}

func decryptSubscriptionShareRecord(id string, share model.SubscriptionShare, c secret.Cipher) (model.SubscriptionShare, error) {
	if err := rejectMalformedSecretEnvelope(share.Token); err != nil {
		return model.SubscriptionShare{}, fmt.Errorf("decrypt subscription share %s token: %w", id, err)
	}
	if !c.Enabled() && secret.IsEnvelope(share.Token) {
		return model.SubscriptionShare{}, lostMasterKeyError()
	}
	token, err := c.Decrypt(share.Token)
	if err != nil {
		return model.SubscriptionShare{}, fmt.Errorf("decrypt subscription share %s token: %w", id, err)
	}
	share.Token = token
	return share, nil
}

// Subscription Raw can contain bearer credentials and complete proxy URIs. It
// is opaque to the store, but not public at rest, so every backend seals it at
// this shared per-record boundary.
func encryptSubscriptionSnapshotRecord(id string, snapshot model.SubscriptionSnapshot, c secret.Cipher) (model.SubscriptionSnapshot, error) {
	if snapshot.Raw != "" && (c == nil || !c.Enabled()) {
		return model.SubscriptionSnapshot{}, fmt.Errorf("encrypt subscription snapshot %s raw: enabled cipher is required", id)
	}
	raw, err := c.Encrypt(snapshot.Raw)
	if err != nil {
		return model.SubscriptionSnapshot{}, fmt.Errorf("encrypt subscription snapshot %s raw: %w", id, err)
	}
	snapshot.Raw = raw
	return snapshot, nil
}

func rejectSubscriptionSecretsWithoutCipher(st State, c secret.Cipher) error {
	if c != nil && c.Enabled() {
		return nil
	}
	for id, share := range st.SubscriptionShares {
		if share.Token != "" {
			return fmt.Errorf("subscription share %s token requires an enabled cipher", id)
		}
	}
	for id, snapshot := range st.SubscriptionSnapshots {
		if snapshot.Raw != "" {
			return fmt.Errorf("subscription snapshot %s raw requires an enabled cipher", id)
		}
	}
	return nil
}

func decryptSubscriptionSnapshotRecord(id string, snapshot model.SubscriptionSnapshot, c secret.Cipher) (model.SubscriptionSnapshot, error) {
	if err := rejectMalformedSecretEnvelope(snapshot.Raw); err != nil {
		return model.SubscriptionSnapshot{}, fmt.Errorf("decrypt subscription snapshot %s raw: %w", id, err)
	}
	if !c.Enabled() && secret.IsEnvelope(snapshot.Raw) {
		return model.SubscriptionSnapshot{}, lostMasterKeyError()
	}
	raw, err := c.Decrypt(snapshot.Raw)
	if err != nil {
		return model.SubscriptionSnapshot{}, fmt.Errorf("decrypt subscription snapshot %s raw: %w", id, err)
	}
	snapshot.Raw = raw
	return snapshot, nil
}

func rejectMalformedSecretEnvelope(value string) error {
	if strings.HasPrefix(value, "lat$") && !secret.IsEnvelope(value) {
		return fmt.Errorf("malformed encrypted envelope")
	}
	return nil
}

func encryptOIDCAuthStateRecord(id string, authState auth.OIDCAuthState, c secret.Cipher) (auth.OIDCAuthState, error) {
	encState, err := c.Encrypt(authState.State)
	if err != nil {
		return auth.OIDCAuthState{}, fmt.Errorf("encrypt oidc auth state %s state: %w", id, err)
	}
	encVerifier, err := c.Encrypt(authState.CodeVerifier)
	if err != nil {
		return auth.OIDCAuthState{}, fmt.Errorf("encrypt oidc auth state %s code verifier: %w", id, err)
	}
	authState.State = encState
	authState.CodeVerifier = encVerifier
	return authState, nil
}

func decryptOIDCAuthStateRecord(id string, authState auth.OIDCAuthState, c secret.Cipher) (auth.OIDCAuthState, error) {
	if !c.Enabled() && (secret.IsEnvelope(authState.State) || secret.IsEnvelope(authState.CodeVerifier)) {
		return auth.OIDCAuthState{}, lostMasterKeyError()
	}
	decState, err := c.Decrypt(authState.State)
	if err != nil {
		return auth.OIDCAuthState{}, fmt.Errorf("decrypt oidc auth state %s state: %w", id, err)
	}
	decVerifier, err := c.Decrypt(authState.CodeVerifier)
	if err != nil {
		return auth.OIDCAuthState{}, fmt.Errorf("decrypt oidc auth state %s code verifier: %w", id, err)
	}
	authState.State = decState
	authState.CodeVerifier = decVerifier
	return authState, nil
}

func encryptTaskRecord(id string, task model.Task, c secret.Cipher) (model.Task, error) {
	script, err := c.Encrypt(task.Script)
	if err != nil {
		return model.Task{}, fmt.Errorf("encrypt task %s script: %w", id, err)
	}
	task.Script = script
	return task, nil
}

func decryptTaskRecord(id string, task model.Task, c secret.Cipher) (model.Task, error) {
	if !c.Enabled() && secret.IsEnvelope(task.Script) {
		return model.Task{}, lostMasterKeyError()
	}
	script, err := c.Decrypt(task.Script)
	if err != nil {
		return model.Task{}, fmt.Errorf("decrypt task %s script: %w", id, err)
	}
	task.Script = script
	return task, nil
}

func sessionStorageKey(id string) string {
	return opaqueStorageKey("session", id)
}

func totpChallengeStorageKey(id string) string {
	return opaqueStorageKey("totp_challenge", id)
}

func oidcAuthStateStorageKey(state string) string {
	return opaqueStorageKey("oidc_auth_state", state)
}

func opaqueStorageKey(kind, id string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + id))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func recordID(key, id string) string {
	if id != "" {
		return id
	}
	return key
}

func lostMasterKeyError() error {
	return fmt.Errorf("state contains encrypted secrets but no master key is configured (set %s or %s)",
		secret.EnvMasterKey, secret.EnvMasterKeyFile)
}

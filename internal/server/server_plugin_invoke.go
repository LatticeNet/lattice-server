package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/id"
	"github.com/LatticeNet/lattice-server/internal/outbound"
	"github.com/LatticeNet/lattice-server/internal/plugin"
	"github.com/LatticeNet/lattice-server/internal/rbac"
	"github.com/LatticeNet/lattice-server/internal/telemetry"
)

// contributionsIfActive returns a plugin's UI contributions only when the plugin
// is active, so the dashboard renders a plugin's UI exactly when it is active.
func contributionsIfActive(ui *plugin.ManifestUI, status string) *plugin.ManifestUI {
	if status == model.PluginStatusActive {
		return ui
	}
	return nil
}

// handlePluginContributions is the low-sensitivity discovery endpoint the
// dashboard sidebar uses. It intentionally does NOT expose lifecycle controls,
// bundle paths, signatures, digests, or inactive plugins, and it filters
// contributed nav/views/actions by the caller's RBAC scopes. The full plugin
// registry remains behind /api/plugins (audit:read).
func (s *Server) handlePluginContributions(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	loaded := s.plugins.snapshot()
	views := make([]pluginView, 0, len(loaded))
	for _, pl := range loaded {
		inst, ok := s.store.PluginInstallation(pl.Manifest.ID)
		if !ok || inst.Status != model.PluginStatusActive || pl.Manifest.UI == nil {
			continue
		}
		ui := filterPluginUIForPrincipal(pl.Manifest.UI, pl.Manifest.Interfaces, p)
		if ui == nil || (len(ui.Nav) == 0 && len(ui.Views) == 0) {
			continue
		}
		interfaces := filterPluginInterfacesForUI(ui, pl.Manifest.Interfaces, p)
		views = append(views, pluginView{
			ID: pl.Manifest.ID, Name: pl.Manifest.Name, Type: pl.Manifest.Type,
			Version: pl.Manifest.Version, Publisher: pl.Manifest.Publisher,
			Capabilities: []string{},
			Status:       inst.Status, Active: true, UI: ui,
			Interfaces:     interfaces,
			CallTimeoutsMS: s.pluginCallTimeoutsMS(pl.Manifest.ID, interfaces),
			UIRuntime:      pluginUIRuntimeForLoaded(pl),
		})
	}
	writeJSON(w, http.StatusOK, views)
}

func pluginUIRuntimeForLoaded(loaded plugin.Loaded) *pluginUIRuntimeView {
	ui := loaded.Manifest.UIRuntime
	if !plugin.IsManifestV2OrV3(loaded.Manifest.Schema) || ui == nil || loaded.ArtifactDigest == "" {
		return nil
	}
	return &pluginUIRuntimeView{
		Mode:          ui.Mode,
		EntryURL:      "/api/plugins/assets/" + loaded.Manifest.ID + "/" + strings.ToLower(loaded.ArtifactDigest) + "/" + ui.Entrypoint,
		BridgeVersion: ui.BridgeVersion,
		AssetDigest:   strings.ToLower(loaded.ArtifactDigest),
	}
}

func filterPluginUIForPrincipal(ui *plugin.ManifestUI, contracts []plugin.InterfaceContract, p principal) *plugin.ManifestUI {
	if ui == nil {
		return nil
	}
	contractScopes := map[string][]string{}
	for _, c := range contracts {
		for _, method := range c.MethodContracts() {
			scopes, _ := c.EffectiveMethodScopes(method.Name)
			contractScopes[c.Service+"/"+method.Name] = scopes
		}
	}
	visibleRoutes := map[string]struct{}{}
	out := &plugin.ManifestUI{}
	for _, n := range ui.Nav {
		if !principalHasScopes(p, n.Scopes) {
			continue
		}
		out.Nav = append(out.Nav, n)
		visibleRoutes[n.Route] = struct{}{}
	}
	for _, v := range ui.Views {
		viewHasVisibleNav := false
		if _, ok := visibleRoutes[v.Route]; ok {
			viewHasVisibleNav = true
		}
		viewSourceAllowed := v.Source != nil && principalHasScopes(p, contractScopes[v.Source.Interface+"/"+v.Source.Method])
		if !viewHasVisibleNav && !viewSourceAllowed {
			continue
		}
		vv := v
		if len(v.Actions) > 0 {
			vv.Actions = nil
			for _, a := range v.Actions {
				required := uniqueStrings(append(append([]string(nil), contractScopes[a.Interface+"/"+a.Method]...), a.Scopes...))
				if principalHasScopes(p, required) {
					vv.Actions = append(vv.Actions, a)
				}
			}
		}
		out.Views = append(out.Views, vv)
	}
	return out
}

func filterPluginInterfacesForUI(ui *plugin.ManifestUI, contracts []plugin.InterfaceContract, p principal) []plugin.InterfaceContract {
	if ui == nil {
		return nil
	}
	needed := map[string]map[string]struct{}{}
	add := func(service, method string) {
		if service == "" || method == "" {
			return
		}
		if needed[service] == nil {
			needed[service] = map[string]struct{}{}
		}
		needed[service][method] = struct{}{}
	}
	for _, v := range ui.Views {
		if v.Kind == "sandbox" {
			for _, contract := range contracts {
				for _, method := range contract.MethodContracts() {
					add(contract.Service, method.Name)
				}
			}
		}
		if v.Source != nil {
			add(v.Source.Interface, v.Source.Method)
		}
		for _, a := range v.Actions {
			add(a.Interface, a.Method)
		}
	}
	if len(needed) == 0 {
		return nil
	}
	out := []plugin.InterfaceContract{}
	for _, c := range contracts {
		methodSet := needed[c.Service]
		if len(methodSet) == 0 {
			continue
		}
		methods := []string{}
		methodSpecs := []plugin.InterfaceMethod{}
		for _, method := range c.MethodContracts() {
			scopes, _ := c.EffectiveMethodScopes(method.Name)
			if _, ok := methodSet[method.Name]; ok && principalHasScopes(p, scopes) {
				methods = append(methods, method.Name)
				methodSpecs = append(methodSpecs, method)
			}
		}
		if len(methods) == 0 {
			continue
		}
		filtered := plugin.InterfaceContract{
			Service: c.Service,
			Methods: methods,
			Scopes:  append([]string(nil), c.Scopes...),
		}
		if c.TypedMethods() {
			filtered.Methods = nil
			filtered.MethodSpecs = methodSpecs
		}
		out = append(out, filtered)
	}
	return out
}

// handlePluginCall is the design-10 dashboard->plugin gateway. The dashboard
// calls a plugin's declared interface method; the server checks the interface's
// declared scopes against the principal, then dispatches through the RPC registry
// (operator-initiated: the directed plugin->plugin allow-list does not apply —
// RBAC scopes + audit are the gate). Routes uniformly to in-core services (e.g.
// latticenet.vpn-core/nodes) and runner-backed plugin services.
func (s *Server) handlePluginCall(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	var req struct {
		ID      string          `json:"id"`
		Service string          `json:"service"`
		Method  string          `json:"method"`
		Payload json.RawMessage `json:"payload"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.ID == "" || req.Service == "" || req.Method == "" {
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, nil, "deny", "id, service and method are required")
		writeError(w, http.StatusBadRequest, errors.New("id, service and method are required"))
		return
	}
	// Sub-Store's apply_revision publishes a revision to existing share
	// holders, so it runs only as an approved plan's apply step, and its
	// fetch returns every selected row's addresses and template, so it runs
	// only as core's own refresh: never as an operator's call, whatever the
	// manifest declares (substore_svc_plans.go).
	if subStoreCoreOnlyMethod(req.Service, req.Method) {
		reason := subStoreCoreOnlyRefusal(req.Method)
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, nil, "deny", reason)
		writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, reason))
		return
	}
	// The plugin must be ACTIVE and must DECLARE this service+method (with its
	// required scopes) in its manifest interfaces — a call to an undeclared
	// service is refused even if the registry has it.
	methodContract, ok := s.pluginCallMethod(req.ID, req.Service, req.Method)
	if !ok {
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, nil, "deny", "plugin does not expose this interface/method (or is not active)")
		writeError(w, http.StatusBadRequest, errors.New("plugin does not expose this interface/method (or is not active)"))
		return
	}
	scopes := methodContract.Scopes
	for _, sc := range scopes {
		if ok, reason := pluginGatewayScopeAllowed(p, sc); !ok {
			s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", reason)
			writeError(w, http.StatusForbidden, apiError(model.APIErrorCapabilityDenied, "forbidden"))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.pluginGatewayTimeout(req.ID, req.Service, methodContract))
	defer cancel()
	ctx = context.WithValue(ctx, pluginOperatorPrincipalKey{}, p)
	graphPreviewOperation := req.Service == req.ID+"/subscription" && req.Method == "preview"
	graphSaveOperation := req.Service == req.ID+"/subscription" && req.Method == "save"
	if graphPreviewOperation {
		var releaseGraph func()
		ctx, releaseGraph = s.acquireSubscriptionGraphRead(ctx, vpnCorePluginID)
		defer releaseGraph()
	}
	payload, err := s.resolveSecretOperatorTargets(p, req.ID, req.Payload, methodContract.OperatorTargetFields)
	if err != nil {
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", err.Error())
		writeError(w, http.StatusBadRequest, err)
		return
	}
	operatorTargets, err := extractOperatorTargets(payload, methodContract.OperatorTargetFields)
	if err != nil {
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", err.Error())
		writeError(w, http.StatusBadRequest, err)
		return
	}
	loaded, loadedOK := s.loadedPlugin(req.ID)
	var out []byte
	err = nil
	mutatingSubscriptionStore := req.Service == req.ID+"/subscription" && subscriptionWriteMethod(req.Method)
	finishSubscriptionMutation := func() {}
	if mutatingSubscriptionStore {
		mutationState, releaseMutation, acquireErr := s.acquireSubscriptionPluginGate(ctx, req.ID)
		if acquireErr != nil {
			s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", "subscription mutation canceled")
			writeError(w, http.StatusGatewayTimeout, errors.New("subscription mutation canceled"))
			return
		}
		finished := false
		finishSubscriptionMutation = func() {
			if finished {
				return
			}
			finished = true
			mutationState.mu.Lock()
			mutationState.generation++
			mutationState.mu.Unlock()
			releaseMutation()
		}
		defer finishSubscriptionMutation()
		if subscriptionWriteInvalidates(req.Method) {
			persistMutation := s.store.MarkPluginSubscriptionSnapshotsStale
			if s.subscriptionMutationPersist != nil {
				persistMutation = s.subscriptionMutationPersist
			}
			committed, persistErr := persistMutation(req.ID, s.now())
			if committed {
				mutationState.mu.Lock()
				mutationState.generation++
				mutationState.mu.Unlock()
				s.invalidateSharesForPlugin(req.ID)
			}
			if persistErr != nil {
				finishSubscriptionMutation()
				s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", "subscription mutation authority persistence failed")
				writeError(w, http.StatusBadGateway, errors.New("subscription mutation authority persistence failed"))
				return
			}
		}
		if err := ctx.Err(); err != nil {
			finishSubscriptionMutation()
			writeError(w, http.StatusGatewayTimeout, errors.New("subscription mutation canceled"))
			return
		}
	}
	if graphSaveOperation {
		var releaseGraph func()
		ctx, releaseGraph = s.acquireSubscriptionGraphRead(ctx, vpnCorePluginID)
		defer releaseGraph()
	}
	dispatch := func() {
		switch {
		case loadedOK && plugin.IsManifestV2OrV3(loaded.Manifest.Schema):
			out, err = s.dispatchV2PluginCall(ctx, loaded, req.ID, req.Service, req.Method, payload, operatorTargets)
		case s.pluginRPC == nil:
			err = errors.New("plugin rpc bus unavailable")
		default:
			out, err = s.callCoreServiceForOperator(ctx, req.Service, req.Method, []byte(payload))
			if errors.Is(err, plugin.ErrRPCNoService) {
				out, err = s.callRuntimePluginService(ctx, req.ID, req.Service, req.Method, payload, nil, nil)
			}
		}
	}
	if mutatingSubscriptionStore {
		func() {
			defer func() {
				if recover() != nil {
					err = errors.New("subscription mutation execution failed")
				}
			}()
			dispatch()
		}()
		if err != nil {
			// Plugin diagnostics are untrusted and can contain provider URIs,
			// credentials, or private keys. Mutation failures expose only one
			// stable class to HTTP and durable audit evidence.
			err = errors.New("subscription mutation execution failed")
		}
	} else {
		dispatch()
		// Sub-Store's refusal of an editor preview whose chain asked for
		// the network over fleet nodes is answered as core answers it on
		// the plan paths (substore_script_network.go), not relayed as the
		// plugin's text.
		if err != nil && substoreScriptNetworkRelayMethod(req.ID, req.Service, req.Method) && substoreScriptNetworkRefused(err) {
			err = s.substoreScriptNetworkRelayRefusal(payload)
		}
	}
	finishSubscriptionMutation()
	if err != nil {
		s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "deny", err.Error())
		var operationErr *pluginOperationError
		if errors.As(err, &operationErr) {
			body := withAPIErrorRequestID(w, operationErr.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(operationErr.StatusCode)
			_, _ = w.Write(body)
			return
		}
		var serviceErr *pluginServiceError
		if errors.As(err, &serviceErr) {
			writeError(w, http.StatusBadRequest, errors.New(serviceErr.message))
			return
		}
		writeError(w, http.StatusBadGateway, err)
		return
	}
	s.recordPluginCallAudit(p, req.ID, req.Service, req.Method, scopes, "allow", "")
	// A successful mutation of a plugin's subscription store can change what
	// shares sourcing it render. Drop those cached bodies now — otherwise the
	// edit would only take effect at the cache's revalidation cadence, and the
	// content hash cannot see it (the record changed, not the content).
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if len(out) == 0 {
		_, _ = w.Write([]byte("null"))
		return
	}
	_, _ = w.Write(out)
}

// dispatchV2PluginCall routes a v2 call to whoever the SIGNED MANIFEST says serves it.
//
// A plugin need not carry its own engine — the nftables renderer and the WireGuard
// key/config engine deliberately stay in core so the trust base stays small. What is
// not acceptable is inferring that from the publisher's name: routing used to send any
// service that core happened to own and whose publisher string was "latticenet" to the
// in-core handler, so a manifest could declare methods its own artifact could not serve
// and no operator could see the difference.
//
// Backing is a per-service declaration inside the signed manifest, and dispatch follows
// it exactly:
//
//   - backing "core": a core provider owned by this plugin must exist. If it does not,
//     the call fails — a manifest cannot name core as its backend and have the host
//     quietly find something else.
//   - backing "runtime": the artifact serves it, and core never answers in its place.
//     This is what closes the silent-fallback hole.
//
// There is no third case. A v2 manifest that declares no backing is rejected at load
// (see validateInterfaces), so the host never has to guess who owns a method.
func (s *Server) dispatchV2PluginCall(
	ctx context.Context,
	loaded plugin.Loaded,
	pluginID, service, method string,
	payload json.RawMessage,
	operatorTargets []string,
) ([]byte, error) {
	contract, ok := loaded.Manifest.InterfaceFor(service)
	if !ok {
		return nil, fmt.Errorf("plugin %q does not declare service %q", pluginID, service)
	}
	coreOwns := s.pluginRPC != nil && s.pluginRPC.Owns(pluginID, service)

	switch contract.EffectiveBacking() {
	case plugin.BackingCore:
		if !coreOwns {
			return nil, fmt.Errorf("plugin %q declares service %q as core-backed, but no core provider owns it",
				pluginID, service)
		}
		started := time.Now()
		out, err := s.callCoreServiceForOperator(ctx, service, method, []byte(payload))
		telemetry.ObservePluginCall(pluginID, pluginMethodLabel(pluginID, service, method), time.Since(started), err)
		return out, err
	default:
		if coreOwns {
			// A runtime-backed service shadowed by a core provider is exactly the
			// ambiguity backing exists to remove. Refuse rather than pick one.
			return nil, fmt.Errorf("plugin %q declares service %q as runtime-backed, but a core provider also owns it",
				pluginID, service)
		}
		// A plan-effect method does not answer the browser with whatever JSON the plugin
		// felt like returning. It compiles a plan, and a plan is a proposal: it becomes a
		// pending approval bound to the plugin, its version, its artifact, this request,
		// and the nodes it named. Nothing is applied until an operator reads it and
		// approves that exact hash (§9.3).
		methodContract, _ := contract.MethodContract(method)
		if methodContract.Effect == plugin.InterfaceEffectPlan {
			return s.planPluginOperation(ctx, principalFromContext(ctx), loaded, service, method, payload, operatorTargets, methodContract.Budget)
		}
		return s.callRuntimePluginService(ctx, pluginID, service, method, payload, operatorTargets, methodContract.Budget)
	}
}

// operatorCoreCallKey marks a context as the operator's own gateway call to
// one core-owned service, and carries that service's name. A core provider
// reads it with operatorCalledCoreService to tell the operator's direct call
// from the same service reached by a plugin's rpc:call while that plugin
// serves the operator: both contexts carry the operator principal, and only
// the first answers the operator verbatim.
type operatorCoreCallKey struct{}

// callCoreServiceForOperator is the gateway's call into a core provider on
// the operator's behalf, marked with the service called.
func (s *Server) callCoreServiceForOperator(ctx context.Context, service, method string, payload []byte) ([]byte, error) {
	return s.pluginRPC.CallOperator(context.WithValue(ctx, operatorCoreCallKey{}, service), service, method, payload)
}

// operatorCalledCoreService returns the core service the operator called
// directly through the plugin gateway, or "" when ctx carries no such mark.
func operatorCalledCoreService(ctx context.Context) string {
	service, _ := ctx.Value(operatorCoreCallKey{}).(string)
	return service
}

// principalFromContext recovers the operator the gateway stamped onto the invocation
// context, so the plan path can authorize targets against the person who asked for it.
func principalFromContext(ctx context.Context) principal {
	p, _ := ctx.Value(pluginOperatorPrincipalKey{}).(principal)
	return p
}

func (s *Server) callRuntimePluginService(ctx context.Context, pluginID, service, method string, payload json.RawMessage, operatorTargets []string, budget *plugin.InvokeBudgetSpec) ([]byte, error) {
	if s.pluginRuntime == nil {
		return nil, errors.New("plugin runtime unavailable")
	}
	// A core-only method runs only on its own core path: Sub-Store's
	// apply_revision inside an approved plan's apply, which puts its one-time
	// grant on the context, and its fetch inside core's refresh, which marks
	// the context it calls with. The gateway refuses both for operators; this
	// refuses every other core path too, such as a scheduled run or a
	// plan-effect operation.
	if subStoreCoreOnlyMethod(service, method) {
		if err := subStoreCoreOnlyCallAllowed(ctx, method); err != nil {
			return nil, err
		}
	}
	if budget == nil {
		budget = s.pluginMethodBudget(pluginID, service, method)
	}
	body, err := plugin.EncodeServiceCall(service, method, payload)
	if err != nil {
		return nil, fmt.Errorf("marshal plugin call payload: %w", err)
	}
	started := time.Now()
	resp, err := s.pluginRuntime.InvokeConstrained(ctx, pluginID, "call", body, plugin.InvokeConstraints{
		OperatorTargets: operatorTargets,
		Budget:          budget,
		BudgetLabel:     service + "/" + method,
		Service:         service,
		Method:          method,
	})
	telemetry.ObservePluginCall(pluginID, pluginMethodLabel(pluginID, service, method), time.Since(started), pluginCallFailure(resp, err))
	if err != nil {
		// The system runner reports a plugin's own refusal twice: as a response
		// carrying OK:false + the plugin's message, AND as a non-nil error.
		// When the message is present the refusal is the truth worth answering —
		// honor the response and drop the wrapper. A bare error (timeout, spawn
		// failure, protocol break) stays an upstream 502.
		if !resp.OK && resp.Message != "" {
			return nil, &pluginServiceError{message: resp.Message}
		}
		return nil, err
	}
	if !resp.OK {
		if resp.Message == "" {
			resp.Message = "plugin call failed"
		}
		return nil, &pluginServiceError{message: resp.Message}
	}
	return resp.Result, nil
}

// pluginMethodLabel is the method's name in the metrics store: the service
// without the plugin's own id prefix, then the method, so vpn-core's
// "latticenet.vpn-core/subscription" "fetch" reads "subscription/fetch".
func pluginMethodLabel(pluginID, service, method string) string {
	service = strings.TrimPrefix(service, pluginID+"/")
	if service == "" {
		return method
	}
	return service + "/" + method
}

// withAPIErrorRequestID writes this request's id into a core error body of
// the {"error":{"code":...}} shape, as writeError does for every other API
// error. A core RPC provider builds its body without the request (and an
// in-process handler records it under an id of its own), so without this the
// body's request_id is empty or differs from the X-Lattice-Request-ID header.
// A body of any other shape passes through unchanged.
func withAPIErrorRequestID(w http.ResponseWriter, body []byte) []byte {
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		return body
	}
	var apiErr map[string]json.RawMessage
	if json.Unmarshal(envelope["error"], &apiErr) != nil || apiErr["code"] == nil {
		return body
	}
	requestID := w.Header().Get(requestIDHeader)
	if requestID == "" {
		requestID = id.New("req")
		w.Header().Set(requestIDHeader, requestID)
	}
	apiErr["request_id"], _ = json.Marshal(requestID)
	stamped, err := json.Marshal(apiErr)
	if err != nil {
		return body
	}
	envelope["error"] = stamped
	if out, err := json.Marshal(envelope); err == nil {
		return out
	}
	return body
}

// pluginCallFailure is the failure a plugin call is counted with: a
// transport or runtime error, or the plugin's own refusal (OK false).
func pluginCallFailure(resp plugin.InvokeResponse, err error) error {
	if err != nil {
		return err
	}
	if !resp.OK {
		return errPluginRefused
	}
	return nil
}

var errPluginRefused = errors.New("plugin refused the call")

// pluginServiceError is a plugin's own operator-facing refusal (its
// ErrorResponse channel). It is not an upstream failure: the message is written
// for the operator by the plugin, and the engine redacts internals before they
// reach it. The HTTP layer answers 400 with the message intact instead of a
// sanitised 502 that would read as an infrastructure outage.
type pluginServiceError struct{ message string }

func (e *pluginServiceError) Error() string { return e.message }

// defaultPluginCallTimeout is the gateway's deadline for a method that
// declares no budget and is not a long core method.
const defaultPluginCallTimeout = 15 * time.Second

func pluginCallTimeout(method plugin.InterfaceMethod) time.Duration {
	if method.Budget == nil {
		return defaultPluginCallTimeout
	}
	return plugin.ResolveInvokeBudget(method.Budget, plugin.DefaultInvokeBudgetSpec()).Timeout
}

// pluginGatewayTimeout is how long the gateway gives one call: the core
// provider's own deadline when core owns the service and sets one (the
// probe's run), otherwise the method's signed budget or the default.
func (s *Server) pluginGatewayTimeout(pluginID, service string, method plugin.InterfaceMethod) time.Duration {
	if d, ok := coreMethodTimeout(service, method.Name); ok && s.pluginRPC != nil && s.pluginRPC.Owns(pluginID, service) {
		return d
	}
	return pluginCallTimeout(method)
}

// pluginCallTimeoutsMS lists every callable method whose gateway deadline is
// not the default, in milliseconds by service and method. The console's
// bridge has a fixed timeout of its own; without this it cut every call the
// server was still prepared to wait for.
func (s *Server) pluginCallTimeoutsMS(pluginID string, contracts []plugin.InterfaceContract) map[string]map[string]int64 {
	var out map[string]map[string]int64
	for _, c := range contracts {
		for _, method := range c.MethodContracts() {
			d := s.pluginGatewayTimeout(pluginID, c.Service, method)
			if d == defaultPluginCallTimeout {
				continue
			}
			if out == nil {
				out = map[string]map[string]int64{}
			}
			if out[c.Service] == nil {
				out[c.Service] = map[string]int64{}
			}
			out[c.Service][method.Name] = d.Milliseconds()
		}
	}
	return out
}

func (s *Server) pluginMethodBudget(pluginID, service, method string) *plugin.InvokeBudgetSpec {
	loaded, ok := s.loadedPlugin(pluginID)
	if !ok || !plugin.IsManifestV2OrV3(loaded.Manifest.Schema) {
		return nil
	}
	contract, ok := loaded.Manifest.InterfaceFor(service)
	if !ok {
		return nil
	}
	methodContract, ok := contract.MethodContract(method)
	if !ok {
		return nil
	}
	return methodContract.Budget
}

// pluginCallScopes returns all scopes required to call an ACTIVE plugin's
// service+method. It includes the interface contract scopes and any stricter
// matching UI action scopes, because ViewAction.Scopes are part of the security
// contract and must not be frontend-only.
func (s *Server) pluginCallScopes(pluginID, service, method string) ([]string, bool) {
	contract, ok := s.pluginCallMethod(pluginID, service, method)
	return contract.Scopes, ok
}

func (s *Server) pluginCallMethod(pluginID, service, method string) (plugin.InterfaceMethod, bool) {
	inst, ok := s.store.PluginInstallation(pluginID)
	if !ok || inst.Status != model.PluginStatusActive {
		return plugin.InterfaceMethod{}, false
	}
	for _, pl := range s.plugins.snapshot() {
		if pl.Manifest.ID != pluginID {
			continue
		}
		for _, c := range pl.Manifest.Interfaces {
			if c.Service != service {
				continue
			}
			if methodContract, declared := c.MethodContract(method); declared {
				methodScopes, _ := c.EffectiveMethodScopes(method)
				scopes := append([]string(nil), methodScopes...)
				if pl.Manifest.UI != nil {
					for _, v := range pl.Manifest.UI.Views {
						for _, a := range v.Actions {
							if a.Interface == service && a.Method == method {
								scopes = append(scopes, a.Scopes...)
							}
						}
					}
				}
				methodContract.Scopes = uniqueStrings(scopes)
				return methodContract, true
			}
		}
	}
	return plugin.InterfaceMethod{}, false
}

func extractOperatorTargets(payload json.RawMessage, fields []string) ([]string, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	var values map[string]json.RawMessage
	if len(payload) == 0 || json.Unmarshal(payload, &values) != nil {
		return nil, errors.New("plugin method payload must be an object with operator target fields")
	}
	targets := make([]string, 0, len(fields))
	for _, field := range fields {
		var target string
		if raw := values[field]; len(raw) == 0 || json.Unmarshal(raw, &target) != nil || strings.TrimSpace(target) == "" {
			return nil, fmt.Errorf("operator target field %q must be a non-empty string", field)
		}
		target = strings.TrimSpace(target)
		if err := outbound.GuardOperatorURL(target); err != nil {
			return nil, fmt.Errorf("operator target field %q is invalid: %s", field, redactOperatorTarget(err, target))
		}
		targets = append(targets, target)
	}
	return uniqueStrings(targets), nil
}

// redactOperatorTarget keeps a guard failure's reason but strips the secret-bearing
// target out of it. An operator target may carry its secret in the URL path, and this
// text reaches both the audit record and the API response — the audit record must
// never contain it.
func redactOperatorTarget(err error, target string) string {
	message := err.Error()
	// *url.Error renders as `parse "<url>": <reason>` with the URL quoted and escaped,
	// so scrubbing the raw target cannot remove it. Keep only the reason, which never
	// carries the URL.
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		message = urlErr.Err.Error()
	}
	if target == "" {
		return message
	}
	// Any other guard that echoes the target does so either raw or Go-escaped.
	escaped := strconv.Quote(target)
	for _, form := range []string{target, escaped, escaped[1 : len(escaped)-1]} {
		message = strings.ReplaceAll(message, form, "[redacted]")
	}
	return message
}

func (s *Server) recordPluginCallAudit(p principal, pluginID, service, method string, scopes []string, decision, reason string) {
	scope := "plugin"
	if len(scopes) > 0 {
		scope = strings.Join(scopes, ",")
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID: id.New("audit"), Action: "plugin.call", Scope: scope, Decision: decision, Reason: reason,
		Metadata: map[string]string{"plugin_id": pluginID, "service": service, "method": method},
	})
}

func uniqueStrings(values []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func principalHasScopes(p principal, scopes []string) bool {
	for _, sc := range scopes {
		if ok, _ := pluginGatewayScopeAllowed(p, sc); !ok {
			return false
		}
	}
	return true
}

func pluginGatewayScopeAllowed(p principal, scope string) (bool, string) {
	if !rbac.Allows(p.Principal, scope, "") {
		return false, "missing scope " + scope
	}
	if pluginGatewayScopeRequiresUnrestrictedAllowlist(scope) && principalHasNodeRestriction(p) {
		switch {
		case strings.HasPrefix(scope, "proxy:"):
			return false, "global proxy plugin views require an unrestricted server allowlist"
		case strings.HasPrefix(scope, "vpncore:"):
			return false, "global vpn-core plugin views require an unrestricted server allowlist"
		case strings.HasPrefix(scope, "substore:"):
			return false, "global sub-store plugin views require an unrestricted server allowlist"
		case strings.HasPrefix(scope, "vpn:"):
			return false, "the outbound probe requires an unrestricted server allowlist"
		}
		return false, "global network plugin views require an unrestricted server allowlist"
	}
	return true, ""
}

func pluginGatewayScopeRequiresUnrestrictedAllowlist(scope string) bool {
	switch scope {
	case "proxy:*", "proxy:read", "proxy:admin",
		"vpncore:*", "vpncore:read", "vpncore:admin",
		"substore:*", "substore:read", "substore:admin",
		// The probe dials from the control plane, not from a node, so a
		// node-confined principal has no node it could be confined to.
		"vpn:*", "vpn:probe",
		"node:read", "node:admin",
		"network:plan", "network:apply",
		"netguard:read", "netguard:admin":
		return true
	default:
		return false
	}
}

// diagnosticPluginActions is the closed set of actions reachable through the raw
// invoke channel. Everything with an effect on domain state must go through
// /api/plugins/call, which is the only path that enforces the manifest's
// per-method scopes, binds operator targets to a single invocation, and (for
// host-risk work) requires a plan and an approval.
//
// This list must stay closed. `call` and `plan` would bypass per-method scopes;
// `execute` would bypass the whole plan/approval/one-time-capability binding, so
// an operator holding only plugin:admin could apply host changes unreviewed.
var diagnosticPluginActions = map[string]bool{
	"describe": true,
	"health":   true,
}

// handlePluginInvoke runs one DIAGNOSTIC action on an ACTIVE plugin via the
// runtime (the Tier-2 system runner execs the artifact's {action,payload}->
// {ok,result} protocol). It exists so an operator can interrogate a staged
// artifact directly; it is not a gateway. Gated by plugin:admin, restricted to
// diagnosticPluginActions, and audited. A plugin that is not armed, or whose
// runner cannot invoke (noop), returns an error rather than silently doing
// nothing.
func (s *Server) handlePluginInvoke(w http.ResponseWriter, r *http.Request, p principal) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	if !s.requireScope(w, p, "plugin:admin") {
		return
	}
	var req struct {
		ID      string          `json:"id"`
		Action  string          `json:"action"`
		Payload json.RawMessage `json:"payload"`
	}
	if !decodeClientJSON(w, r, &req) {
		return
	}
	if req.ID == "" || req.Action == "" {
		writeError(w, http.StatusBadRequest, errors.New("id and action are required"))
		return
	}
	if !diagnosticPluginActions[req.Action] {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID: id.New("audit"), Action: "plugin.invoke", Scope: "plugin:admin", Decision: "deny",
			Reason:   "action is not a diagnostic action; use /api/plugins/call",
			Metadata: map[string]string{"plugin_id": req.ID, "plugin_action": req.Action},
		})
		writeError(w, http.StatusForbidden, errors.New("only diagnostic actions may be invoked directly; use /api/plugins/call"))
		return
	}
	if s.pluginRuntime == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("plugin runtime unavailable"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	resp, err := s.pluginRuntime.Invoke(ctx, req.ID, req.Action, req.Payload)
	if err != nil {
		s.recordPrincipalAudit(p, model.AuditEvent{
			ID: id.New("audit"), Action: "plugin.invoke", Scope: "plugin:admin", Decision: "deny",
			Reason: err.Error(), Metadata: map[string]string{"plugin_id": req.ID, "plugin_action": req.Action},
		})
		writeError(w, http.StatusBadGateway, err)
		return
	}
	s.recordPrincipalAudit(p, model.AuditEvent{
		ID: id.New("audit"), Action: "plugin.invoke", Scope: "plugin:admin", Decision: "allow",
		Metadata: map[string]string{"plugin_id": req.ID, "plugin_action": req.Action},
	})
	out := map[string]any{"ok": resp.OK, "message": resp.Message, "result": resp.Result}
	if len(resp.Warnings) > 0 {
		out["warnings"] = resp.Warnings
	}
	writeJSON(w, http.StatusOK, out)
}

// The subscription service's write methods, which the gateway runs under the
// plugin's subscription gate (acquireSubscriptionPluginGate) as a plan apply
// does, with the generation bumped around the call so a refresh in flight is
// discarded. Every error one of them returns is replaced with one fixed
// string, because plugin diagnostics are untrusted.
//
// The gate-only methods touch no live record document, no setting and no live
// index entry (the order field, a staged document and its staged facts, a
// never-live entry), so they leave every snapshot and every cached body as it
// is. The others can change what a render reads, so before the call every
// snapshot of the plugin is marked stale and every cached body of its shares
// dropped; save_settings is among them because render reads the settings on
// every call. A drag in the Records table no longer re-renders every share or
// refetches every source (S2 plan section 2.6).
var (
	subscriptionGateOnlyWriteMethods     = []string{"reorder", "migrate_record", "discard_staged"}
	subscriptionInvalidatingWriteMethods = []string{"save", "delete", "import", "migrate", "restore", "purge", "migrate_store", "save_settings"}
)

// subscriptionWriteMethod reports a write method of a subscription service.
func subscriptionWriteMethod(method string) bool {
	return slices.Contains(subscriptionGateOnlyWriteMethods, method) || slices.Contains(subscriptionInvalidatingWriteMethods, method)
}

// subscriptionWriteInvalidates reports a write method that stale-marks the
// plugin's snapshots and drops its shares' cached bodies.
func subscriptionWriteInvalidates(method string) bool {
	return slices.Contains(subscriptionInvalidatingWriteMethods, method)
}

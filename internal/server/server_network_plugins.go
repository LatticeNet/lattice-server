package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	ngdomain "github.com/LatticeNet/lattice-server/internal/domains/netguard"
	wgdomain "github.com/LatticeNet/lattice-server/internal/domains/wireguard"
	"github.com/LatticeNet/lattice-server/internal/rbac"
)

const (
	netGuardPluginID         = ngdomain.PluginID
	netGuardFirewallService  = ngdomain.FirewallService
	wireGuardPluginID        = wgdomain.PluginID
	wireGuardNetworksService = wgdomain.NetworksService
)

type pluginOperatorPrincipalKey struct{}

type pluginOperationError struct {
	StatusCode int
	Body       []byte
}

func (e *pluginOperationError) Error() string {
	return fmt.Sprintf("plugin operation returned HTTP %d", e.StatusCode)
}

type pluginOperationRecorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *pluginOperationRecorder) Header() http.Header {
	return r.header
}

func (r *pluginOperationRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *pluginOperationRecorder) Write(value []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(value)
}

func pluginOperatorPrincipal(ctx context.Context) (principal, error) {
	p, ok := ctx.Value(pluginOperatorPrincipalKey{}).(principal)
	if !ok {
		return principal{}, errors.New("plugin operator principal unavailable")
	}
	return p, nil
}

// invokePluginOperation lets sandbox interfaces share the exact validation,
// authorization, audit, and approval path used by the corresponding REST API.
// It intentionally does not run auth middleware: the gateway already supplied
// the authenticated principal, which is passed explicitly to the handler.
func invokePluginOperation(
	ctx context.Context,
	method string,
	payload []byte,
	handler func(http.ResponseWriter, *http.Request, principal),
) ([]byte, error) {
	p, err := pluginOperatorPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://plugin.operation/", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	recorder := &pluginOperationRecorder{header: make(http.Header)}
	handler(recorder, req, p)
	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}
	body := append([]byte(nil), recorder.body.Bytes()...)
	if recorder.status < 200 || recorder.status >= 300 {
		return nil, &pluginOperationError{StatusCode: recorder.status, Body: body}
	}
	return body, nil
}

// invokePluginQuery is invokePluginOperation for the read handlers that take
// their input from the URL query rather than a body. It shares the same
// principal, authorization, and audit path as the REST route — the point of
// routing plugin calls through the handlers is that there is exactly one
// implementation of each operation's rules.
func invokePluginQuery(
	ctx context.Context,
	query url.Values,
	handler func(http.ResponseWriter, *http.Request, principal),
) ([]byte, error) {
	p, err := pluginOperatorPrincipal(ctx)
	if err != nil {
		return nil, err
	}
	target := "http://plugin.operation/"
	if encoded := query.Encode(); encoded != "" {
		target += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	recorder := &pluginOperationRecorder{header: make(http.Header)}
	handler(recorder, req, p)
	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}
	body := append([]byte(nil), recorder.body.Bytes()...)
	if recorder.status < 200 || recorder.status >= 300 {
		return nil, &pluginOperationError{StatusCode: recorder.status, Body: body}
	}
	return body, nil
}

func (s *Server) registerNetworkPluginRPC() {
	if s.pluginRPC == nil {
		return
	}
	if err := ngdomain.Register(s.pluginRPC, serverNetGuardHost{s: s}); err != nil {
		s.logger.Printf("netguard: register %s failed: %v", netGuardFirewallService, err)
	}
	if err := wgdomain.Register(s.pluginRPC, serverWireGuardHost{s: s}); err != nil {
		s.logger.Printf("wireguard: register %s failed: %v", wireGuardNetworksService, err)
	}
}

type serverNetGuardHost struct {
	s *Server
}

func (h serverNetGuardHost) ListGroups(ctx context.Context) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodGet, nil, h.s.handleNetGuardGroups)
}
func (h serverNetGuardHost) ListZones(ctx context.Context) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodGet, nil, h.s.handleNetGuardZones)
}
func (h serverNetGuardHost) ListNodes(ctx context.Context) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodGet, nil, h.s.handleNetGuardNodes)
}
func (h serverNetGuardHost) UpsertGroup(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardGroups)
}
func (h serverNetGuardHost) DeleteGroup(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleDeleteSecurityGroup)
}
func (h serverNetGuardHost) UpsertZone(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardZones)
}
func (h serverNetGuardHost) DeleteZone(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleDeleteGuardZone)
}
func (h serverNetGuardHost) UpsertBinding(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardBindings)
}
func (h serverNetGuardHost) Adopt(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardAdopt)
}
func (h serverNetGuardHost) Plan(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardPlan)
}
func (h serverNetGuardHost) ListNodeGroupBindings(ctx context.Context) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodGet, nil, h.s.handleNetGuardNodeGroupBindings)
}
func (h serverNetGuardHost) UpsertNodeGroupBinding(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardNodeGroupBindings)
}
func (h serverNetGuardHost) DeleteNodeGroupBinding(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleDeleteNetGuardNodeGroupBinding)
}
func (h serverNetGuardHost) PlanNodeGroups(ctx context.Context, req []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, req, h.s.handleNetGuardNodeGroupPlan)
}
func (h serverNetGuardHost) Review(ctx context.Context, query url.Values) ([]byte, error) {
	return invokePluginQuery(ctx, query, h.s.handleNetGuardReview)
}
func (h serverNetGuardHost) Reality(ctx context.Context, query url.Values) ([]byte, error) {
	return invokePluginQuery(ctx, query, h.s.handleNetGuardReality)
}

func (s *Server) netGuardFirewallRPC(ctx context.Context, method string, request []byte) ([]byte, error) {
	return ngdomain.Dispatch(ctx, serverNetGuardHost{s: s}, method, request)
}

type serverWireGuardHost struct {
	s *Server
}

func (h serverWireGuardHost) Nodes() []model.Node {
	return h.s.store.Nodes()
}

func (h serverWireGuardHost) NodeStatus(node model.Node, now time.Time) string {
	return deriveNodeStatus(node, now, h.s.store.NodeLastSeenSlack(node.ID), nil).Status
}

func (h serverWireGuardHost) Now() time.Time {
	return h.s.now()
}

func (h serverWireGuardHost) OperatorPrincipal(ctx context.Context) (rbac.Principal, error) {
	p, err := pluginOperatorPrincipal(ctx)
	if err != nil {
		return rbac.Principal{}, err
	}
	return p.Principal, nil
}

func (h serverWireGuardHost) PlanMesh(ctx context.Context, request []byte) ([]byte, error) {
	return invokePluginOperation(ctx, http.MethodPost, request, h.s.handleWireGuardPlan)
}

func (s *Server) wireGuardNetworksRPC(ctx context.Context, method string, request []byte) ([]byte, error) {
	return wgdomain.Dispatch(ctx, serverWireGuardHost{s: s}, method, request)
}

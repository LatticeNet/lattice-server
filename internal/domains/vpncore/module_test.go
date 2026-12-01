package vpncore

import (
	"context"
	"testing"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

func TestVPNCoreDomainRegistersAllServices(t *testing.T) {
	reg := plugin.NewRPCRegistry()
	echo := func(_ context.Context, method string, _ []byte) ([]byte, error) {
		return []byte(`{"method":"` + method + `"}`), nil
	}
	err := Register(reg, Host{
		Nodes:               echo,
		Lines:               echo,
		Users:               echo,
		UsersAdmin:          echo,
		Usage:               echo,
		Profiles:            echo,
		SubscriptionSources: echo,
		Probe:               echo,
		Identities:          echo,
	}, nil)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	svcs := reg.Services()
	if len(svcs) != len(ServiceCatalog) {
		t.Fatalf("registered %d services, want %d", len(svcs), len(ServiceCatalog))
	}
	out, err := reg.CallOperator(context.Background(), LinesService, "catalogue", nil)
	if err != nil || string(out) != `{"method":"catalogue"}` {
		t.Fatalf("lines/catalogue dispatch failed: %s err=%v", out, err)
	}
}

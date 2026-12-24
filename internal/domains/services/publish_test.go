package services

import (
	"errors"
	"testing"

	"github.com/LatticeNet/lattice-sdk/model"
)

// publishScripts is every script that publishes a name or closes its front.
func publishScripts(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	tunnel := &model.TunnelProfile{ID: "tun_1", TunnelID: "6f1c0000-0000-4000-8000-000000000001", Ingress: []model.TunnelIngress{{Hostname: "old.example.org", Service: "http://127.0.0.1:1"}}}
	for _, front := range []string{FrontNginx, FrontCaddy, FrontCloudflared} {
		for _, access := range []string{AccessPublic, AccessBearer, AccessCloudflare} {
			if front == FrontCloudflared && access == AccessBearer {
				continue
			}
			p := boxPublication(t, front, func(r *model.ServicePublishProposalRequest) {
				if r.AccessMode = access; access == AccessBearer {
					r.BearerSecretRef = "app"
				}
			})
			if front == FrontCloudflared {
				p.Tunnel = tunnel
			}
			publish, err := PublishScript(p)
			if err != nil {
				t.Fatal(err)
			}
			closing, err := CloseScript(p)
			if err != nil {
				t.Fatal(err)
			}
			out[front+" "+access], out[front+" close"] = publish, closing
		}
	}
	return out
}

func TestPublishScriptsParse(t *testing.T) { scriptsParse(t, publishScripts(t)) }

func TestNormalizePublish(t *testing.T) {
	no := false
	good := model.ServicePublishProposalRequest{ServiceID: "service:n/systemd/a.service", Hostname: " App.Example.org ", Front: "nginx", AccessMode: "public"}
	r, err := NormalizePublish(good)
	if err != nil || r.Hostname != "app.example.org" || r.PathPrefix != "/" || r.HealthPath != "/" || r.DNSMode != "auto" || !*r.Proxied || !*r.Declare {
		t.Fatalf("%+v, %v", r, err)
	}
	for name, change := range map[string]func(*model.ServicePublishProposalRequest){
		"front":       func(r *model.ServicePublishProposalRequest) { r.Front = "apache" },
		"access_mode": func(r *model.ServicePublishProposalRequest) { r.AccessMode = "basic" },
		"bearer_secret_ref": func(r *model.ServicePublishProposalRequest) {
			r.AccessMode, r.BearerSecretRef = AccessBearer, "../shadow"
		},
		"dns_mode":    func(r *model.ServicePublishProposalRequest) { r.DNSMode = "yes" },
		"proxied":     func(r *model.ServicePublishProposalRequest) { r.AccessMode, r.Proxied = AccessCloudflare, &no },
		"path_prefix": func(r *model.ServicePublishProposalRequest) { r.PathPrefix = "/a { }" },
		"health_path": func(r *model.ServicePublishProposalRequest) { r.PathPrefix, r.HealthPath = "/app", "/apple" },
	} {
		r := good
		change(&r)
		var field *FieldProblem
		if _, err := NormalizePublish(r); !errors.As(err, &field) || field.Field != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, change := range []func(*model.ServicePublishProposalRequest){
		func(r *model.ServicePublishProposalRequest) { r.AccessMode = "passkey_session" },
		func(r *model.ServicePublishProposalRequest) { r.Front, r.AccessMode = FrontCloudflared, AccessBearer },
	} {
		r := good
		change(&r)
		if _, err := NormalizePublish(r); !errors.Is(err, ErrAccessPolicy) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	for origin, want := range map[string]string{"127.0.0.1:80": "http://127.0.0.1:80", "https://[::1]:8443/": "https://[::1]:8443", "localhost:3000": "http://localhost:3000",
		"http://169.254.169.254:80": "", "http://a;b:80": "", "ftp://a:1": "", "http://a:99999": "", "http://u@a:1": "", "http://a:1/x": ""} {
		if got, err := NormalizeOrigin(origin, FrontNginx); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", origin, got, err)
		}
	}
	if _, err := NormalizeOrigin("http://10.0.0.1:80", FrontCloudflared); err == nil {
		t.Error("a tunnel took an origin that cannot be checked")
	}
}

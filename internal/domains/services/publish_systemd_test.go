package services

import (
	"strings"
	"testing"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/store"
)

func boxPublication(t *testing.T, front string, change func(*model.ServicePublishProposalRequest)) Publication {
	t.Helper()
	r := model.ServicePublishProposalRequest{ServiceID: "service:n/systemd/app.service", Hostname: "app.example.org", Front: front, Origin: "127.0.0.1:8099", AccessMode: AccessPublic, HealthPath: "/up"}
	if change != nil {
		change(&r)
	}
	r, err := NormalizePublish(r)
	if err != nil {
		t.Fatal(err)
	}
	if r.Origin, err = NormalizeOrigin(r.Origin, r.Front); err != nil {
		t.Fatal(err)
	}
	record, err := RecordFor(r.Hostname, "pub_1", *r.Proxied, model.Node{PublicIP: "203.0.113.7"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return Publication{Hostname: r.Hostname, NodeID: "n", Spec: store.PublishSpec{ID: "pub_1", Request: r, Record: record, DNSMode: DNSModeAuto}}
}

// The box needs nginx and caddy for this one.
func TestSystemdPublishThroughAFront(t *testing.T) {
	b := newSystemdBox(t)
	if _, err := b.sh(`command -v nginx && command -v caddy`); err != nil {
		t.Skip("the image has no nginx and caddy")
	}
	b.must(`cat > /usr/local/bin/app <<'X'
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 8099, Listen => 5, ReuseAddr => 1) or die;
while (my $c = $s->accept) {
  my $l = <$c>;
  while (my $h = <$c>) { last if $h eq "\r\n" }
  my $ok = $l =~ m{ (/up|/app/up) };
  print $c "HTTP/1.1 ", ($ok ? "200 OK" : "404 Not Found"), "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  close $c;
}
X
printf '[Service]\nExecStart=/usr/bin/perl /usr/local/bin/app\n' > /etc/systemd/system/app.service
systemctl daemon-reload; systemctl start app
printf ':80 {\n respond "the default site"\n}\nimport conf.d/*\n' > /etc/caddy/Caddyfile; mkdir -p /etc/caddy/conf.d
mkdir -p /etc/lattice/secrets; printf 'the-token-of-the-app-1234\n' > /etc/lattice/secrets/app; chmod 600 /etc/lattice/secrets/app`)
	status := func(header string) string {
		out, _ := b.sh(ProbeFunctions + `probe_http 80 /up app.example.org "" "` + header + `"`)
		return out
	}
	for _, front := range []string{FrontNginx, FrontCaddy} {
		t.Run(front, func(t *testing.T) {
			b.must(`systemctl start ` + front)
			t.Cleanup(func() { _, _ = b.sh(`systemctl stop ` + front) })
			publish := func(p Publication) (string, error) {
				t.Helper()
				script, err := PublishScript(p)
				if err != nil {
					t.Fatal(err)
				}
				return b.sh(script)
			}
			open := func(what string, p Publication) {
				t.Helper()
				if out, err := publish(p); err != nil {
					t.Fatalf("%s: %v %s\n%s", what, err, out, tailOf(b.logs()))
				} else if strings.Contains(out, "the-token-of") {
					t.Errorf("%s tells the token: %s", what, out)
				}
			}
			file := boxPublication(t, front, nil).file()

			open("public", boxPublication(t, front, nil))
			if got := status(""); got != "200" {
				t.Errorf("public: %s", got)
			}
			open("bearer", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) {
				r.AccessMode, r.BearerSecretRef = AccessBearer, "app"
			}))
			if a, z, y := status(""), status("Authorization: Bearer the-token-of-the-app-1234"), status("Authorization: Bearer the-token-of-the-app-1235"); a != "401" || z != "200" || y != "401" {
				t.Errorf("bearer: anonymous %s, with the token %s, with another %s", a, z, y)
			}
			if got := b.must(`stat -c %a ` + file); got != "600" && got != "640" {
				t.Errorf("the file with the token has mode %s", got)
			}
			before := b.must(`cat ` + file)
			refused := func(what string, p Publication) {
				t.Helper()
				if out, err := publish(p); err == nil {
					t.Errorf("%s was published: %s", what, out)
				}
				if got := b.must(`cat ` + file); got != before {
					t.Errorf("%s: the front is now %s", what, got)
				}
				b.until(5*time.Second, what+" changes nothing", func() bool {
					return status("Authorization: Bearer the-token-of-the-app-1234") == "200" && status("") == "401"
				})
			}
			refused("an origin that does not answer", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) { r.Origin = "127.0.0.1:8098" }))
			refused("a token that is not on the node", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) {
				r.AccessMode, r.BearerSecretRef = AccessBearer, "missing"
			}))
			b.must(`printf 'x"; } evil { return 200; #\n' > /etc/lattice/secrets/evil; chmod 600 /etc/lattice/secrets/evil; cp /etc/lattice/secrets/app /etc/lattice/secrets/open; chmod 644 /etc/lattice/secrets/open`)
			refused("a token that is configuration", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) { r.AccessMode, r.BearerSecretRef = AccessBearer, "evil" }))
			refused("a token that everybody can read", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) { r.AccessMode, r.BearerSecretRef = AccessBearer, "open" }))

			open("access", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) { r.AccessMode = AccessCloudflare }))
			if a, z := status(""), status("Cf-Access-Jwt-Assertion: x"); a != "403" || z != "200" {
				t.Errorf("access: %s without and %s with the assertion", a, z)
			}
			open("a path", boxPublication(t, front, func(r *model.ServicePublishProposalRequest) { r.PathPrefix, r.HealthPath = "/app", "/app/up" }))
			if got := status(""); got != "404" {
				t.Errorf("beside the path: %s", got)
			}

			closing, err := CloseScript(boxPublication(t, front, nil))
			if err != nil {
				t.Fatal(err)
			}
			b.must(closing)
			if out := b.must(`ls -A ` + file[:strings.LastIndexByte(file, '/')]); out != "" {
				t.Errorf("closing leaves %s", out)
			}

			// What somebody else configured stays.
			other := file[:strings.LastIndexByte(file, '/')] + "/mine" + file[strings.LastIndexByte(file, '.'):]
			b.must(map[string]string{
				FrontNginx: `printf 'server {\n listen 80;\n server_name other.example.org\n   app.example.org;\n return 204;\n}\n' > ` + other,
				FrontCaddy: `printf 'http://app.example.org {\n respond 204\n}\n' > ` + other,
			}[front] + `; systemctl reload ` + front)
			if out, err := publish(boxPublication(t, front, nil)); err == nil || !strings.Contains(out, other+" already") {
				t.Errorf("a name of somebody else: %v %s", err, out)
			}
			b.must(`mv ` + other + ` ` + file + `; systemctl reload ` + front)
			if out, err := publish(boxPublication(t, front, nil)); err == nil || !strings.Contains(out, "was not written by Lattice") {
				t.Errorf("a file of somebody else: %v %s", err, out)
			}
			b.must(`rm ` + file)
		})
	}
	t.Run("without a certificate and without the proxy", func(t *testing.T) {
		no := false
		b.must(`systemctl start nginx`)
		script, err := PublishScript(boxPublication(t, FrontNginx, func(r *model.ServicePublishProposalRequest) { r.Proxied = &no }))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := b.sh(script); err == nil || !strings.Contains(out, "no certificate") {
			t.Errorf("%v %s", err, out)
		}
	})
}

func TestSystemdPublishScriptsPassShellcheck(t *testing.T) {
	newSystemdBox(t).shellcheck(publishScripts(t))
}

package services

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/LatticeNet/lattice-sdk/model"
	"github.com/LatticeNet/lattice-server/internal/applyskel"
	"github.com/LatticeNet/lattice-server/internal/cftunnel"
	"github.com/LatticeNet/lattice-server/internal/store"
)

// Publishing leads a hostname to a service through a front on its node. The front
// comes first and has to pass its checks on the node; only then does the name get
// a record at Cloudflare.

const (
	FrontNginx       = "nginx"
	FrontCaddy       = "caddy"
	FrontCloudflared = "cloudflared"

	AccessPublic     = "public"
	AccessCloudflare = "cloudflare_access"
	AccessBearer     = "bearer_header"

	DNSModeAuto   = "cloudflare_auto"
	DNSModeManual = "manual_diff"

	// SecretDir is where the nodes keep the bearer tokens that a plan names. A
	// token is never on the control plane.
	SecretDir = "/etc/lattice/secrets" // #nosec G101 -- a directory, not a credential

	publishMark = "# Managed by Lattice service.publish"
)

var (
	// ErrAccessPolicy answers an access mode that Lattice cannot test on the node.
	ErrAccessPolicy = errors.New("this access mode is not available for the front: Lattice could not test it before the name goes public")

	secretRefRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	prefixRE    = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,200}$`)
	originHost  = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	tunnelRE    = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
)

// Publication is everything that a plan to publish a name is made of.
type Publication struct {
	Hostname, NodeID string
	Spec             store.PublishSpec
	// Tunnel is the profile of a cloudflared front as it is now.
	Tunnel *model.TunnelProfile
}

// NormalizePublish checks a proposal and fills in every default but the origin.
func NormalizePublish(r model.ServicePublishProposalRequest) (model.ServicePublishProposalRequest, error) {
	for _, field := range []*string{&r.ServiceID, &r.Hostname, &r.Front, &r.Origin, &r.PathPrefix, &r.AccessMode, &r.BearerSecretRef, &r.DNSMode, &r.DDNSProfileID, &r.HealthPath, &r.Reason} {
		*field = strings.TrimSpace(*field)
	}
	r.Hostname = strings.ToLower(r.Hostname)
	r.PathPrefix = cmp.Or(r.PathPrefix, "/")
	r.HealthPath = cmp.Or(r.HealthPath, r.PathPrefix)
	r.DNSMode = cmp.Or(r.DNSMode, "auto")
	yes := true
	r.Proxied, r.Declare = cmp.Or(r.Proxied, &yes), cmp.Or(r.Declare, &yes)
	switch {
	case !slices.Contains([]string{FrontNginx, FrontCaddy, FrontCloudflared}, r.Front):
		return r, problem("front", "must be nginx, caddy or cloudflared")
	case r.AccessMode == "passkey_session", r.AccessMode == AccessBearer && r.Front == FrontCloudflared:
		return r, ErrAccessPolicy
	case !slices.Contains([]string{AccessPublic, AccessCloudflare, AccessBearer}, r.AccessMode):
		return r, problem("access_mode", "must be public, cloudflare_access or bearer_header")
	case r.AccessMode == AccessBearer && !secretRefRE.MatchString(r.BearerSecretRef):
		return r, problem("bearer_secret_ref", "must name a file in %s on the node that holds the token", SecretDir)
	case r.AccessMode != AccessBearer && r.BearerSecretRef != "":
		return r, problem("bearer_secret_ref", "is only for access_mode bearer_header")
	case r.DNSMode != "auto" && r.DNSMode != DNSModeManual:
		return r, problem("dns_mode", "must be auto or manual_diff")
	case !*r.Proxied && (r.AccessMode == AccessCloudflare || r.Front == FrontCloudflared):
		return r, problem("proxied", "must be on: this only works for traffic that passes Cloudflare")
	case !prefixRE.MatchString(r.PathPrefix) || strings.Contains(r.PathPrefix, "//"):
		return r, problem("path_prefix", "must be a path such as /app")
	case !checkPathRE.MatchString(r.HealthPath):
		return r, problem("health_path", "must be the path of a URL")
	case !underPrefix(r.HealthPath, r.PathPrefix):
		return r, problem("health_path", "must be below path_prefix")
	}
	if r.PathPrefix != "/" {
		r.PathPrefix = strings.TrimSuffix(r.PathPrefix, "/")
	}
	return r, CheckReason(&r.Reason)
}

func underPrefix(path, prefix string) bool {
	path, _, _ = strings.Cut(path, "?")
	prefix = strings.TrimSuffix(prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// NormalizeOrigin makes a URL without a path of an origin, which can be host:port.
func NormalizeOrigin(raw, front string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", problem("origin", "must be host:port or a URL without a path")
	}
	addr, err := netip.ParseAddr(u.Hostname())
	switch {
	case err != nil && !originHost.MatchString(u.Hostname()):
		return "", problem("origin", "must be host:port or a URL without a path")
	case err == nil && (addr.IsLinkLocalUnicast() || addr.Zone() != ""):
		return "", problem("origin", "must not be a link-local address")
	case front == FrontCloudflared && (u.Scheme != "http" || u.Port() == "" || err == nil && !addr.IsLoopback() || err != nil && u.Hostname() != "localhost"):
		return "", problem("origin", "must be http on a loopback port, which can be checked before the tunnel leads there")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", problem("origin", "has no valid port")
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

// OriginOf finds where a front of the machine reaches a service: at its only TCP
// port. known says that the service is listed or declared.
func OriginOf(ctx context.Context, host Host, serviceID string) (origin string, known bool, err error) {
	r, err := readNodeOf(ctx, host, serviceID)
	if err != nil {
		return "", false, err
	}
	s := r.row(serviceID)
	if s == nil {
		return "", false, nil
	}
	hosts := map[int]string{}
	for _, raw := range s.Ports {
		l, ok := ParseListener(raw)
		if !ok || l.Proto != model.NetProtoTCP {
			continue
		}
		at := l.Host
		if addr, err := netip.ParseAddr(at); err != nil || addr.IsUnspecified() {
			at = "127.0.0.1"
		}
		if l.First != l.Last {
			return "", true, nil
		}
		if hosts[l.First] != "127.0.0.1" {
			hosts[l.First] = at
		}
	}
	if len(hosts) != 1 {
		return "", true, nil
	}
	for port, at := range hosts {
		origin = "http://" + net.JoinHostPort(at, strconv.Itoa(port))
	}
	return origin, true, nil
}

// Fronted reports whether a front of the machine already answers for a name.
func Fronted(ctx context.Context, host Host, nodeID, name string) (bool, error) {
	g, err := GroundOf(ctx, host, []string{nodeID}, nil)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(g.Names(), func(n string) bool { return strings.EqualFold(n, name) }), nil
}

// RecordFor is the record that leads a name to its front.
func RecordFor(hostname, publishID string, proxied bool, node model.Node, tunnel *model.TunnelProfile) (store.DNSRecord, error) {
	r := store.DNSRecord{Name: hostname, Proxied: proxied, TTL: 300, Comment: "Managed by Lattice publish " + publishID}
	if proxied {
		r.TTL = 1
	}
	if tunnel != nil {
		if !tunnelRE.MatchString(tunnel.TunnelID) {
			return r, errors.New("the tunnel of the node has no id of Cloudflare, so no record can lead to it")
		}
		r.Type, r.Content = "CNAME", strings.ToLower(tunnel.TunnelID)+".cfargotunnel.com"
		return r, nil
	}
	if addr, err := netip.ParseAddr(node.PublicIP); err == nil && addr.Is4() {
		r.Type, r.Content = "A", addr.String()
		return r, nil
	}
	if addr, err := netip.ParseAddr(cmp.Or(node.PublicIPv6, node.PublicIP)); err == nil && addr.Is6() {
		r.Type, r.Content = "AAAA", addr.String()
		return r, nil
	}
	return r, errors.New("the node has no public address that a record could name")
}

// WithRoute is the profile with a rule for the name, or without one when origin is
// empty.
func WithRoute(tunnel model.TunnelProfile, hostname, origin, prefix string) model.TunnelProfile {
	rules := slices.DeleteFunc(slices.Clone(tunnel.Ingress), func(i model.TunnelIngress) bool { return strings.EqualFold(i.Hostname, hostname) })
	if origin != "" {
		rule := model.TunnelIngress{Hostname: hostname, Service: origin}
		if prefix != "/" {
			rule.Path = "^" + regexp.QuoteMeta(prefix) + "(/.*)?$"
		}
		rules = append(rules, rule)
	}
	tunnel.Ingress = rules
	return tunnel
}

func (p Publication) file() string {
	switch p.Spec.Request.Front {
	case FrontNginx:
		return "/etc/nginx/conf.d/lattice-pub-" + p.Hostname + ".conf"
	case FrontCaddy:
		return "/etc/caddy/conf.d/lattice-pub-" + p.Hostname + ".caddy"
	}
	return "/etc/cloudflared/config.yml"
}

// bearerPlace stands in a front for the token, which only the node knows.
const bearerPlace = "@BEARER@"

func (p Publication) nginx() string {
	r := p.Spec.Request
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nserver {\n    listen 80;\n", publishMark)
	if p.Spec.Record.Type == "AAAA" {
		b.WriteString("    listen [::]:80;\n")
	}
	fmt.Fprintf(&b, "    server_name %s;\n", p.Hostname)
	switch r.AccessMode {
	case AccessBearer:
		fmt.Fprintf(&b, "    if ($http_authorization != \"Bearer %s\") { return 401; }\n", bearerPlace)
	case AccessCloudflare:
		b.WriteString("    if ($http_cf_access_jwt_assertion = \"\") { return 403; }\n")
	}
	proto := "$scheme"
	if *r.Proxied {
		proto = "https" // what the visitor uses, however Cloudflare reaches the node
	}
	pass := fmt.Sprintf(`        proxy_pass %s;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto %s;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
    }
`, r.Origin, proto)
	if r.PathPrefix == "/" {
		b.WriteString("    location / {\n" + pass)
	} else {
		fmt.Fprintf(&b, "    location = %s {\n%s    location ^~ %s/ {\n%s    location / { return 404; }\n", r.PathPrefix, pass, r.PathPrefix, pass)
	}
	b.WriteString("}\n")
	return b.String()
}

// certificate is where certbot keeps the one of the name, if there is one.
func (p Publication) certificate() string { return "/etc/letsencrypt/live/" + p.Hostname }

func (p Publication) nginxTLS() string {
	listen := "    listen 443 ssl;\n"
	if p.Spec.Record.Type == "AAAA" {
		listen += "    listen [::]:443 ssl;\n"
	}
	return fmt.Sprintf("%s    ssl_certificate %s/fullchain.pem;\n    ssl_certificate_key %s/privkey.pem;\n", listen, p.certificate(), p.certificate())
}

func (p Publication) caddy() string {
	r := p.Spec.Request
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nhttp://%s, https://%s {\n", publishMark, p.Hostname, p.Hostname)
	if *r.Proxied {
		b.WriteString("\ttls internal\n") // Cloudflare has the certificate that visitors see
	}
	b.WriteString("\troute {\n")
	switch r.AccessMode {
	case AccessBearer:
		fmt.Fprintf(&b, "\t\t@denied not header Authorization \"Bearer %s\"\n\t\trespond @denied 401\n", bearerPlace)
	case AccessCloudflare:
		b.WriteString("\t\t@denied not header Cf-Access-Jwt-Assertion *\n\t\trespond @denied 403\n")
	}
	if r.PathPrefix == "/" {
		fmt.Fprintf(&b, "\t\treverse_proxy %s\n", r.Origin)
	} else {
		fmt.Fprintf(&b, "\t\t@app path %s %s/*\n\t\treverse_proxy @app %s\n\t\trespond 404\n", r.PathPrefix, r.PathPrefix, r.Origin)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// PublishPlan is what an operator approves. Like the plan of a trial it can be made
// again from what is stored.
func PublishPlan(p Publication) (string, error) {
	script, err := PublishScript(p)
	if err != nil {
		return "", err
	}
	r, record := p.Spec.Request, p.Spec.Record
	secret := ""
	if r.BearerSecretRef != "" {
		secret = SecretDir + "/" + r.BearerSecretRef + " on the node"
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(planHeader("Lattice service publish",
		planLine{"action", "service.publish"}, planLine{"publish_id", p.Spec.ID}, planLine{"node_id", p.NodeID}, planLine{"service", r.ServiceID}, planLine{"hostname", p.Hostname},
		planLine{"path_prefix", r.PathPrefix}, planLine{"front", r.Front}, planLine{"origin", r.Origin}, planLine{"access_mode", r.AccessMode}, planLine{"bearer_secret", secret},
		planLine{"health_check", "https://" + p.Hostname + r.HealthPath}, planLine{"dns_mode", p.Spec.DNSMode}, planLine{"ddns_profile_id", r.DDNSProfileID},
		planLine{"declare", strconv.FormatBool(*r.Declare)}, planLine{"script_sha256", scriptSum(script)}))
	b.WriteString("\n1. The node takes the rule below, checks it on its own port, and takes it back if a check fails.\n")
	switch r.AccessMode {
	case AccessPublic:
		b.WriteString("   Everyone who has the name reaches the service.\n")
	case AccessBearer:
		b.WriteString("   A request without the token has to be refused, and one with it has to be served.\n")
	case AccessCloudflare:
		b.WriteString("   Lattice neither creates nor reads the Access application of the name: without one at Cloudflare ")
		if r.Front == FrontCloudflared {
			b.WriteString("everyone reaches the service.\n")
		} else {
			b.WriteString("the front refuses everyone.\n   Whoever knows the address of the node can get around Access unless its firewall lets only Cloudflare in.\n")
		}
	}
	if r.Front == FrontCloudflared {
		fmt.Fprintf(&b, "\n--- %s\n+++ %s\n+  - hostname: %s\n", p.file(), p.file(), p.Hostname)
		rules := WithRoute(*p.Tunnel, p.Hostname, r.Origin, r.PathPrefix).Ingress
		if rule := rules[len(rules)-1]; rule.Path != "" {
			fmt.Fprintf(&b, "+    path: %s\n", rule.Path)
		}
		fmt.Fprintf(&b, "+    service: %s\n", r.Origin)
	} else {
		b.WriteString("\n" + addedFile(p.file(), p.front()))
	}
	if r.Front == FrontNginx {
		fmt.Fprintf(&b, "\nIf the node has a certificate in %s, the server also has:\n%s", p.certificate(), p.nginxTLS())
		if *r.Proxied {
			b.WriteString("Without one it answers on port 80 only, and the zone must not use the TLS mode Full.\n")
		} else {
			b.WriteString("Without one nothing is published.\n")
		}
	}
	if p.Spec.DNSMode == DNSModeAuto {
		b.WriteString("\n2. Lattice then writes this record to Cloudflare. If Cloudflare refuses it, the rule on the node is taken away again.\n")
	} else {
		b.WriteString("\n2. Lattice writes no DNS. Create this record at Cloudflare yourself once the plan is applied:\n")
	}
	b.WriteString("\n" + string(raw) + "\n")
	return b.String(), nil
}

func (p Publication) front() string {
	if p.Spec.Request.Front == FrontCaddy {
		return p.caddy()
	}
	return p.nginx()
}

func (p Publication) vars() string {
	return fmt.Sprintf("HOST=%s\nCONF=%s\nMARK=%s\n", ShellQuote(p.Hostname), ShellQuote(p.file()), ShellQuote(publishMark))
}

const nginxFunctions = `need nginx awk
reload() { nginx -t && { systemctl reload nginx 2>/dev/null || nginx -s reload; }; }
`

const caddyFunctions = `need caddy
reload() { caddy validate --config /etc/caddy/Caddyfile && { systemctl reload caddy 2>/dev/null || caddy reload --config /etc/caddy/Caddyfile; }; }
`

// ours refuses to touch a file that Lattice did not write.
const ours = `[ ! -L "$CONF" ] || fail "$CONF is a link"
[ ! -e "$CONF" ] || [ "$(head -n 1 "$CONF")" = "$MARK" ] || fail "$CONF was not written by Lattice"
`

// restore puts back what the file was before, which for a new name is nothing.
const restore = `if [ -e "$W/old" ]; then cp -p "$W/old" "$CONF"; else rm -f "$CONF"; fi
reload || say "the front does not take its configuration back; look at it now"
rm -rf "$W"`

const loopbackCheck = `N=0
until passes; do
  N=$((N + 1))
  [ "$N" -lt 10 ] || fail "the check through the front does not pass"
  sleep 1
done
`

// PublishScript sets up the front on the node. The control plane goes on with DNS
// only after it succeeded.
func PublishScript(p Publication) (string, error) {
	if p.Spec.Request.Front == FrontCloudflared {
		return p.tunnelScript(WithRoute(*p.Tunnel, p.Hostname, p.Spec.Request.Origin, p.Spec.Request.PathPrefix), true)
	}
	r := p.Spec.Request
	pre := ScriptHead("lattice-publish") + p.vars() + ProbeFunctions + "need timeout bash systemctl\n"
	// token fills the token in. It never becomes an argument of a command.
	pre += `token() {
  while IFS= read -r line; do
    case "$line" in
      *` + bearerPlace + `*) printf '%s%s%s\n' "${line%%` + bearerPlace + `*}" "$TOKEN" "${line#*` + bearerPlace + `}" ;;
      *) printf '%s\n' "$line" ;;
    esac
  done
}
TOKEN=
MODE=0644
`
	if r.AccessMode == AccessBearer {
		pre += "SECRET=" + ShellQuote(SecretDir+"/"+r.BearerSecretRef) + `
[ -f "$SECRET" ] || fail "$SECRET does not exist on this node"
[ -z "$(find "$SECRET" -perm /077)" ] || fail "$SECRET can be read by others; chmod 600 it"
TOKEN=$(cat "$SECRET")
case "$TOKEN" in
  *[!A-Za-z0-9._~+/=-]*) fail "$SECRET holds characters that no bearer token has" ;;
esac
[ "${#TOKEN}" -ge 16 ] || fail "the token in $SECRET is shorter than 16 characters"
MODE=0600
`
	}
	probe := fmt.Sprintf("probe_http 80 %s \"$HOST\"", ShellQuote(r.HealthPath))
	switch r.AccessMode {
	case AccessBearer:
		pre += "passes() { between \"$(" + probe + ")\" 401 403 && between \"$(" + probe + " \"$SECRET\")\" 200 399; }\n"
	case AccessCloudflare:
		pre += "passes() { between \"$(" + probe + ")\" 403 403 && between \"$(" + probe + " '' 'Cf-Access-Jwt-Assertion: lattice-check')\" 200 399; }\n"
	default:
		pre += "passes() { between \"$(" + probe + ")\" 200 399; }\n"
	}
	body := ""
	if r.Front == FrontNginx {
		pre += nginxFunctions + `[ -d /etc/nginx/conf.d ] || fail "this nginx has no /etc/nginx/conf.d"
` + ours + `nginx -t || fail "the configuration of nginx is broken already"
OTHER=$(nginx -T 2>/dev/null | awk -v host="$HOST" -v conf="$CONF" '
  /^# configuration file / { file = $4; sub(/:$/, "", file); names = 0; next }
  file == conf { next }
  { sub(/#.*/, ""); for (i = 1; i <= NF; i++) {
      if ($i == "server_name") { names = 1; continue }
      if (names) { n = tolower($i); end = sub(/;.*/, "", n); if (n == host && !hit) { hit = 1; print file }; if (end) names = 0 }
    } }')
[ -z "$OTHER" ] || fail "$OTHER already answers for $HOST"
`
		plain := p.nginx()
		at := strings.Index(plain, "    server_name ")
		body += `if [ -s "` + p.certificate() + `/fullchain.pem" ] && [ -s "` + p.certificate() + `/privkey.pem" ]; then
` + WriteFile(`"$W/new"`, plain[:at]+p.nginxTLS()+plain[at:]) + "else\n"
		if !*r.Proxied {
			body += "fail \"this node has no certificate for $HOST, and without the proxy of Cloudflare visitors would see none\"\n"
		} else {
			body += WriteFile(`"$W/new"`, plain)
		}
		body += "fi\n"
	} else {
		dots := strings.ReplaceAll(p.Hostname, ".", `\.`)
		pre += caddyFunctions + `grep -Eq '^[[:space:]]*import[[:space:]]+(/etc/caddy/)?conf\.d/\*' /etc/caddy/Caddyfile || fail "/etc/caddy/Caddyfile does not import conf.d/*"
` + ours + `mkdir -p /etc/caddy/conf.d
OTHER=$(grep -rlE '(^|[^A-Za-z0-9.-])` + dots + `([^A-Za-z0-9.-]|$)' /etc/caddy | grep -vxF "$CONF" | head -n 1 || true)
[ -z "$OTHER" ] || fail "$OTHER already names $HOST"
# Caddy reads its files as its own user.
if [ "$MODE" = 0600 ]; then
  RUNS_AS=$(systemctl show -p User --value caddy.service)
  if [ -n "$RUNS_AS" ]; then GROUP=$(id -gn "$RUNS_AS"); MODE=0640; fi
fi
`
		body += WriteFile(`"$W/new"`, p.caddy())
	}
	loaded := ""
	if r.Front == FrontNginx {
		loaded = `nginx -T 2>/dev/null | grep -Fq "# configuration file $CONF:" || fail "nginx does not read $CONF"
`
	}
	body += `token < "$W/new" > "$CONF.new"
[ -z "${GROUP:-}" ] || chgrp "$GROUP" "$CONF.new"
chmod "$MODE" "$CONF.new"
mv -f "$CONF.new" "$CONF"
` + `reload || fail "the front refuses its new configuration"
` + loaded + loopbackCheck
	return pre + "W=$(mktemp -d)\n[ ! -e \"$CONF\" ] || cp -p \"$CONF\" \"$W/old\"\n" +
		applyskel.WrapPOSIXExitGuard("rm -f \"$CONF.new\"\n"+restore, body) + "rm -rf \"$W\"\nsay \"$HOST leads to " + r.Origin + " on this node\"\n", nil
}

// tunnelScript writes the file of cloudflared, which has the rules of every name of
// the tunnel. Lattice replaces it only while it is what Lattice wrote.
func (p Publication) tunnelScript(next model.TunnelProfile, check bool) (string, error) {
	var config string
	if len(next.Ingress) == 0 {
		next.Ingress = []model.TunnelIngress{{Hostname: p.Hostname, Service: "http_status:404"}}
	}
	config, err := cftunnel.GenerateConfig(next)
	if err != nil {
		return "", err
	}
	// The plan of the tunnel page writes the file without the mark.
	known := "none"
	if before, err := cftunnel.GenerateConfig(*p.Tunnel); err == nil {
		known = scriptSum(before)
	}
	script := ScriptHead("lattice-publish") + p.vars() + ProbeFunctions + `need cloudflared timeout bash systemctl sha256sum
[ ! -L "$CONF" ] || fail "$CONF is a link"
if [ -e "$CONF" ] && [ "$(head -n 1 "$CONF")" != "$MARK" ]; then
  [ "$(sha256sum < "$CONF" | cut -d ' ' -f 1)" = ` + known + ` ] || fail "$CONF was not written by Lattice"
fi
if systemctl cat cloudflared.service 2>/dev/null | grep -Eq '^ExecStart=.*--token'; then fail "this tunnel takes its rules from Cloudflare and not from $CONF"; fi
reload() { cloudflared --config "$CONF" ingress validate && systemctl restart cloudflared && sleep 2 && systemctl is-active --quiet cloudflared; }
mkdir -p /etc/cloudflared
`
	body := WriteFile(`"$CONF.new"`, publishMark+"\n"+config) + "chmod 0644 \"$CONF.new\"\nmv -f \"$CONF.new\" \"$CONF\"\nreload || fail \"cloudflared refuses its new configuration\"\n"
	if check {
		u, err := url.Parse(p.Spec.Request.Origin)
		if err != nil {
			return "", err
		}
		script += fmt.Sprintf("passes() { between \"$(probe_http %s %s \"$HOST\")\" 200 399; }\n", u.Port(), ShellQuote(p.Spec.Request.HealthPath))
		body += loopbackCheck
	}
	return script + "W=$(mktemp -d)\n[ ! -e \"$CONF\" ] || cp -p \"$CONF\" \"$W/old\"\n" +
		applyskel.WrapPOSIXExitGuard("rm -f \"$CONF.new\"\n"+restore, body) + "rm -rf \"$W\"\nsay \"$CONF has the rules for $HOST\"\n", nil
}

// CloseScript takes the front of a name away. For a tunnel, Tunnel is the profile
// that may still have the rule.
func CloseScript(p Publication) (string, error) {
	switch p.Spec.Request.Front {
	case FrontCloudflared:
		return p.tunnelScript(WithRoute(*p.Tunnel, p.Hostname, "", ""), false)
	case FrontCaddy:
		return ScriptHead("lattice-unpublish") + p.vars() + caddyFunctions + ours + "rm -f \"$CONF\"\nreload\nsay \"$HOST is closed on this node\"\n", nil
	}
	return ScriptHead("lattice-unpublish") + p.vars() + nginxFunctions + ours + "rm -f \"$CONF\"\nreload\nsay \"$HOST is closed on this node\"\n", nil
}

// ExpectedStatus is what a check from outside without a credential gets from a name
// that works.
func ExpectedStatus(accessMode string) string {
	switch accessMode {
	case AccessBearer:
		return "401,403"
	case AccessCloudflare:
		return "200-399,401,403"
	}
	return model.MonitorExpectStatusDefault
}

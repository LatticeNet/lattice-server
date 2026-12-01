module github.com/LatticeNet/lattice-server

go 1.26

toolchain go1.26.6

require (
	github.com/LatticeNet/lattice-sdk v0.2.24-0.20261201070026-e11ce95c4f24
	github.com/coreos/go-oidc/v3 v3.18.0
	github.com/descope/virtualwebauthn v1.0.5
	github.com/go-webauthn/webauthn v0.17.4
	github.com/gorilla/websocket v1.5.4-0.20240701034025-d67f41855da4
	go.etcd.io/bbolt v1.4.3
	golang.org/x/oauth2 v0.36.0
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.57.0
)

require golang.org/x/net v0.54.0 // indirect

// filippo.io/age encrypts a share body for its recipient in core (design 28).
require filippo.io/age v1.2.1

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/fxamacker/cbor/v2 v2.9.2 // indirect
	github.com/go-jose/go-jose/v4 v4.1.4 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/x v0.2.6 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sync v0.21.0
	golang.org/x/sys v0.47.0 // indirect
	modernc.org/libc v1.74.4 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.11.0 // indirect
)

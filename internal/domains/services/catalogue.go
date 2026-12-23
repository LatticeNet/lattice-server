package services

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

//go:embed catalogue.json
var catalogueJSON []byte

// catalogueEntry says what a service is. Entries are tried in file order, all
// of them by unit before any by exe or image, because one program can run under
// several units that do different jobs. Supervisor, when set, has to match as
// well. Globs are lower case.
type catalogueEntry struct {
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	System     bool     `json:"system"` // operating-system plumbing, left out of lists by default
	Supervisor string   `json:"supervisor"`
	Unit       []string `json:"unit"`
	Exe        []string `json:"exe"`
	Image      []string `json:"image"`    // repository without tag; docker.io/library/ is implied
	Provides   string   `json:"provides"` // what the machine loses without it
	// Expect names the ports on which such a service listens beyond loopback
	// wherever it is installed, over TCP or UDP. On a node with a baseline any
	// other one is a message, so a port that is merely common does not belong here.
	Expect struct {
		Public []int `json:"public"`
	} `json:"expect"`
}

const categoryOther = "other"

var catalogue = mustParseCatalogue(catalogueJSON)

func mustParseCatalogue(raw []byte) []catalogueEntry {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entries []catalogueEntry
	if err := dec.Decode(&entries); err != nil {
		panic(fmt.Sprintf("services catalogue: %v", err))
	}
	for _, e := range entries {
		for _, port := range e.Expect.Public {
			if port < 1 || port > 65535 {
				panic(fmt.Sprintf("services catalogue: %s: bad port %d", e.Kind, port))
			}
		}
		for _, globs := range [][]string{e.Unit, e.Exe, e.Image} {
			for _, glob := range globs {
				if _, err := path.Match(glob, ""); err != nil || glob == "" || glob != strings.ToLower(glob) {
					panic(fmt.Sprintf("services catalogue: %s: bad glob %q", e.Kind, glob))
				}
			}
		}
	}
	return entries
}

func lookup(supervisor, unit, exe, image string) (catalogueEntry, bool) {
	unit, exe, image = strings.ToLower(unit), strings.ToLower(exe), imageRepository(image)
	for _, match := range []func(catalogueEntry) bool{
		func(e catalogueEntry) bool { return matchAny(e.Unit, unit) },
		func(e catalogueEntry) bool { return matchAny(e.Exe, exe) || matchAny(e.Image, image) },
	} {
		for _, e := range catalogue {
			if (e.Supervisor == "" || e.Supervisor == supervisor) && match(e) {
				return e, true
			}
		}
	}
	return catalogueEntry{}, false
}

func matchAny(globs []string, value string) bool {
	if value == "" {
		return false
	}
	for _, glob := range globs {
		// A service nothing matches is compared with every glob, for all services
		// of the fleet once a minute. The first letter settles most of them.
		if c := glob[0]; c >= 'a' && c <= 'z' && c != value[0] {
			continue
		}
		if ok, _ := path.Match(glob, value); ok {
			return true
		}
	}
	return false
}

// imageRepository strips the tag, the digest and Docker Hub's default prefix.
func imageRepository(image string) string {
	image, _, _ = strings.Cut(strings.ToLower(image), "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		image = image[:i]
	}
	image = strings.TrimPrefix(image, "docker.io/")
	return strings.TrimPrefix(image, "library/")
}

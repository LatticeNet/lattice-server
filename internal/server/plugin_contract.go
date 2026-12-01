package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/LatticeNet/lattice-server/internal/plugin"
)

// CorePluginContract describes the core-backed services and methods registered
// by lattice-server for one official plugin (Design 34). Comparing this against
// a plugin's manifest.json catches method drift (phantom or unlisted methods)
// before a signing ceremony.
type CorePluginContract struct {
	PluginID string                        `json:"plugin_id"`
	Services []plugin.RPCServiceDescriptor `json:"services"`
}

// CorePluginContracts returns every core-backed service registered on s,
// grouped deterministically by owning plugin ID.
func (s *Server) CorePluginContracts() []CorePluginContract {
	if s == nil || s.pluginRPC == nil {
		return nil
	}
	byPlugin := map[string][]plugin.RPCServiceDescriptor{}
	for _, svc := range s.pluginRPC.Services() {
		byPlugin[svc.Owner] = append(byPlugin[svc.Owner], svc)
	}
	ids := make([]string, 0, len(byPlugin))
	for id := range byPlugin {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]CorePluginContract, 0, len(ids))
	for _, id := range ids {
		svcs := byPlugin[id]
		sort.Slice(svcs, func(i, j int) bool { return svcs[i].Service < svcs[j].Service })
		out = append(out, CorePluginContract{PluginID: id, Services: svcs})
	}
	return out
}

// PluginContractDrift reports one discrepancy between a plugin manifest's
// backing="core" declarations and the methods actually registered in server core.
type PluginContractDrift struct {
	PluginID string `json:"plugin_id"`
	Service  string `json:"service"`
	Kind     string `json:"kind"` // missing_in_manifest | phantom_in_manifest | missing_service_in_manifest | phantom_service_in_manifest
	Method   string `json:"method,omitempty"`
}

// DiffManifestCoreContract compares a parsed plugin manifest JSON against the
// server's registered core-backed services for that plugin.
func (s *Server) DiffManifestCoreContract(manifestRaw []byte) ([]PluginContractDrift, error) {
	var manifest struct {
		ID         string `json:"id"`
		Interfaces []struct {
			Service string `json:"service"`
			Backing string `json:"backing"`
			Methods []struct {
				Name string `json:"name"`
			} `json:"methods"`
		} `json:"interfaces"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.ID == "" {
		return nil, fmt.Errorf("manifest missing id")
	}

	coreSvcs := map[string][]string{}
	for _, c := range s.CorePluginContracts() {
		if c.PluginID != manifest.ID {
			continue
		}
		for _, svc := range c.Services {
			coreSvcs[svc.Service] = append([]string(nil), svc.Methods...)
		}
	}

	manifestSvcs := map[string][]string{}
	for _, iface := range manifest.Interfaces {
		if iface.Backing != "core" {
			continue
		}
		methods := make([]string, 0, len(iface.Methods))
		for _, m := range iface.Methods {
			if m.Name != "" {
				methods = append(methods, m.Name)
			}
		}
		sort.Strings(methods)
		manifestSvcs[iface.Service] = methods
	}

	allServices := map[string]struct{}{}
	for svc := range coreSvcs {
		allServices[svc] = struct{}{}
	}
	for svc := range manifestSvcs {
		allServices[svc] = struct{}{}
	}
	svcNames := make([]string, 0, len(allServices))
	for svc := range allServices {
		svcNames = append(svcNames, svc)
	}
	sort.Strings(svcNames)

	var drifts []PluginContractDrift
	for _, svc := range svcNames {
		cMethods, inCore := coreSvcs[svc]
		mMethods, inManifest := manifestSvcs[svc]
		switch {
		case inCore && !inManifest:
			drifts = append(drifts, PluginContractDrift{PluginID: manifest.ID, Service: svc, Kind: "missing_service_in_manifest"})
		case !inCore && inManifest:
			drifts = append(drifts, PluginContractDrift{PluginID: manifest.ID, Service: svc, Kind: "phantom_service_in_manifest"})
		default:
			for _, m := range cMethods {
				if !slices.Contains(mMethods, m) {
					drifts = append(drifts, PluginContractDrift{PluginID: manifest.ID, Service: svc, Kind: "missing_in_manifest", Method: m})
				}
			}
			for _, m := range mMethods {
				if !slices.Contains(cMethods, m) {
					drifts = append(drifts, PluginContractDrift{PluginID: manifest.ID, Service: svc, Kind: "phantom_in_manifest", Method: m})
				}
			}
		}
	}
	return drifts, nil
}

// DiffManifestFileCoreContract reads a manifest.json file from disk and diffs
// its core-backed declarations against the server's registered services.
func (s *Server) DiffManifestFileCoreContract(path string) ([]PluginContractDrift, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	return s.DiffManifestCoreContract(raw)
}

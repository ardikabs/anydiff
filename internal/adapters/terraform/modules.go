package terraform

import (
	"github.com/ardikabs/anydiff/internal/adapters/terraform/detectors"
	tfjson "github.com/hashicorp/terraform-json"
)

// ModuleMeta holds source and version constraint resolved from plan.configuration.
type ModuleMeta struct {
	Source            string
	VersionConstraint string
}

// BuildPriorModuleSet recursively collects all module addresses from prior_state.
func BuildPriorModuleSet(ps *PriorState) map[string]struct{} {
	set := make(map[string]struct{})
	if ps == nil || ps.Values == nil || ps.Values.RootModule == nil {
		return set
	}
	walkPriorModules(ps.Values.RootModule, set)
	return set
}

func walkPriorModules(mod *PriorStateModule, set map[string]struct{}) {
	if mod == nil {
		return
	}
	if mod.Address != "" {
		set[mod.Address] = struct{}{}
	}
	for _, child := range mod.ChildModules {
		walkPriorModules(child, set)
	}
}

// ParseModuleCallNames extracts module call keys from a module_address, stripping
// numeric and string instance indices (e.g., module.a.module.b[0] -> ["a", "b"],
// module.app["prod.east"].module.sub[1] -> ["app", "sub"]).
func ParseModuleCallNames(moduleAddr string) []string {
	segs := detectors.ParseModuleSegments(moduleAddr)
	if len(segs) == 0 {
		return nil
	}
	names := make([]string, len(segs))
	for i, seg := range segs {
		names[i] = seg.CallName
	}
	return names
}

// ResolveModuleMeta walks plan.configuration.root_module.module_calls and nested
// child modules along moduleAddr segments to extract source and version_constraint.
func ResolveModuleMeta(cfg *tfjson.Config, moduleAddr string) ModuleMeta {
	if cfg == nil || cfg.RootModule == nil || moduleAddr == "" {
		return ModuleMeta{}
	}

	names := ParseModuleCallNames(moduleAddr)
	if len(names) == 0 {
		return ModuleMeta{}
	}

	curr := cfg.RootModule
	var call *tfjson.ModuleCall
	for idx, name := range names {
		if curr == nil || curr.ModuleCalls == nil {
			return ModuleMeta{}
		}
		call = curr.ModuleCalls[name]
		if call == nil {
			return ModuleMeta{}
		}
		if idx < len(names)-1 {
			curr = call.Module
		}
	}

	return ModuleMeta{
		Source:            call.Source,
		VersionConstraint: call.VersionConstraint,
	}
}

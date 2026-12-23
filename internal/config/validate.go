package config

import (
	"fmt"
	"strings"
	"time"
)

func validateServices(defs []ServiceDef) error {
	if len(defs) == 0 {
		return fmt.Errorf("at least one service is required")
	}
	defaults := 0
	roots := 0
	names := map[string]bool{}
	paths := map[string]string{}
	aliases := map[string]string{}
	for _, def := range defs {
		if names[def.Name] {
			return fmt.Errorf("duplicate service name %s", def.Name)
		}
		names[def.Name] = true
		if def.Kind == ServiceKindProxy && def.RootDefault {
			return fmt.Errorf("service %s: proxy services cannot set root_default", def.Name)
		}
		if def.Path != "/" && def.RootDefault {
			return fmt.Errorf("service %s: root_default requires path = \"/\"", def.Name)
		}
		if err := validateServicePath(def.Path, def.Name); err != nil {
			return err
		}
		// Proxy services own no container, so there is nothing to stop and
		// no idle timeout to bound.
		if def.Kind != ServiceKindProxy && def.IdleTimeout < time.Minute {
			return fmt.Errorf("service %s: idle timeout must be at least one minute", def.Name)
		}
		if other, ok := paths[def.Path]; ok && def.Path != "/" {
			return fmt.Errorf("services %s and %s share path %s", other, def.Name, def.Path)
		}
		if def.Path != "/" {
			paths[def.Path] = def.Name
			for existing, owner := range paths {
				if existing != "/" && existing != def.Path && (strings.HasPrefix(existing, def.Path) || strings.HasPrefix(def.Path, existing)) {
					return fmt.Errorf("service paths %s (%s) and %s (%s) overlap", def.Path, def.Name, existing, owner)
				}
			}
		} else {
			roots++
			if def.RootDefault {
				defaults++
			}
			if len(def.Aliases) == 0 {
				return fmt.Errorf("root service %s needs at least one alias as its entry point", def.Name)
			}
		}
		for _, alias := range def.Aliases {
			alias = strings.TrimSpace(alias)
			if !serviceAliasPattern.MatchString(alias) {
				return fmt.Errorf("service %s: alias %q must look like \"/prefix\"", def.Name, alias)
			}
			if err := validateServicePath(alias, def.Name); err != nil {
				return err
			}
			if def.Path != "/" && alias == strings.TrimSuffix(def.Path, "/") {
				return fmt.Errorf("service %s: alias %s is already the mount entry", def.Name, alias)
			}
			if owner, ok := aliases[alias]; ok {
				return fmt.Errorf("services %s and %s share alias %s", owner, def.Name, alias)
			}
			if owner, ok := paths[alias]; ok {
				return fmt.Errorf("alias %s collides with the path of service %s", alias, owner)
			}
			for existing, owner := range paths {
				if existing == "/" || strings.HasPrefix(existing, alias+"/") {
					return fmt.Errorf("alias %s collides with the path %s of service %s", alias, existing, owner)
				}
			}
			aliases[alias] = def.Name
		}
	}
	if defaults != 1 {
		if defaults == 0 {
			return fmt.Errorf("exactly one root service must set root_default = true")
		}
		return fmt.Errorf("only one root service may set root_default = true (found %d)", defaults)
	}
	if roots == 0 {
		return fmt.Errorf("at least one root service (path = \"/\") is required")
	}
	return nil
}

func validateServicePath(path, service string) error {
	for _, reserved := range gatewayReservedPaths {
		if path == reserved || strings.HasPrefix(path, reserved+"/") {
			return fmt.Errorf("service %s: path %s is reserved for the gateway", service, path)
		}
	}
	return nil
}

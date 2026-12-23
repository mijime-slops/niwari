package config

import (
	"fmt"
	"strings"
	"time"
)

type serviceValidator struct {
	defaults int
	roots    int
	names    map[string]bool
	paths    map[string]string
	aliases  map[string]string
}

func validateServices(defs []ServiceDef) error {
	if len(defs) == 0 {
		return fmt.Errorf("at least one service is required")
	}
	v := serviceValidator{
		names:   make(map[string]bool),
		paths:   make(map[string]string),
		aliases: make(map[string]string),
	}
	for _, def := range defs {
		if err := v.validateService(def); err != nil {
			return err
		}
	}
	return v.validateRoots()
}

func (v *serviceValidator) validateService(def ServiceDef) error {
	if v.names[def.Name] {
		return fmt.Errorf("duplicate service name %s", def.Name)
	}
	v.names[def.Name] = true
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
	if err := v.registerPath(def); err != nil {
		return err
	}
	return v.validateAliases(def)
}

func (v *serviceValidator) registerPath(def ServiceDef) error {
	if other, ok := v.paths[def.Path]; ok && def.Path != "/" {
		return fmt.Errorf("services %s and %s share path %s", other, def.Name, def.Path)
	}
	if def.Path != "/" {
		v.paths[def.Path] = def.Name
		for existing, owner := range v.paths {
			if existing != "/" && existing != def.Path && (strings.HasPrefix(existing, def.Path) || strings.HasPrefix(def.Path, existing)) {
				return fmt.Errorf("service paths %s (%s) and %s (%s) overlap", def.Path, def.Name, existing, owner)
			}
		}
		return nil
	}
	v.roots++
	if def.RootDefault {
		v.defaults++
	}
	if len(def.Aliases) == 0 {
		return fmt.Errorf("root service %s needs at least one alias as its entry point", def.Name)
	}
	return nil
}

func (v *serviceValidator) validateAliases(def ServiceDef) error {
	for _, raw := range def.Aliases {
		alias := strings.TrimSpace(raw)
		if !serviceAliasPattern.MatchString(alias) {
			return fmt.Errorf("service %s: alias %q must look like \"/prefix\"", def.Name, alias)
		}
		if err := validateServicePath(alias, def.Name); err != nil {
			return err
		}
		if err := v.checkAliasCollision(def, alias); err != nil {
			return err
		}
		v.aliases[alias] = def.Name
	}
	return nil
}

func (v *serviceValidator) checkAliasCollision(def ServiceDef, alias string) error {
	if def.Path != "/" && alias == strings.TrimSuffix(def.Path, "/") {
		return fmt.Errorf("service %s: alias %s is already the mount entry", def.Name, alias)
	}
	if owner, ok := v.aliases[alias]; ok {
		return fmt.Errorf("services %s and %s share alias %s", owner, def.Name, alias)
	}
	if owner, ok := v.paths[alias]; ok {
		return fmt.Errorf("alias %s collides with the path of service %s", alias, owner)
	}
	for existing, owner := range v.paths {
		if existing == "/" || strings.HasPrefix(existing, alias+"/") {
			return fmt.Errorf("alias %s collides with the path %s of service %s", alias, existing, owner)
		}
	}
	return nil
}

func (v *serviceValidator) validateRoots() error {
	if v.defaults != 1 {
		if v.defaults == 0 {
			return fmt.Errorf("exactly one root service must set root_default = true")
		}
		return fmt.Errorf("only one root service may set root_default = true (found %d)", v.defaults)
	}
	if v.roots == 0 {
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

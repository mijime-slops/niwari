package deployer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func (e *Engine) genPath(service string) (string, error) {
	if !serviceNamePattern.MatchString(service) {
		return "", fmt.Errorf("invalid service name %q", service)
	}
	return filepath.Join(e.gensDir, service+".json"), nil
}

func (e *Engine) loadGeneration(service string) (Generation, error) {
	path, err := e.genPath(service)
	if err != nil {
		return Generation{}, err
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Generation{Service: service}, nil
	}
	if err != nil {
		return Generation{}, err
	}
	var gen Generation
	if err := json.Unmarshal(raw, &gen); err != nil {
		return Generation{}, err
	}
	return gen, nil
}

func (e *Engine) saveGeneration(gen Generation) error {
	path, err := e.genPath(gen.Service)
	if err != nil {
		return err
	}
	gen.UpdatedAt = nowUnix()
	data, err := json.MarshalIndent(gen, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, append(data, '\n'), 0o600)
}

func (e *Engine) recordGenerationSuccess(service, previous, commit string) error {
	if !commitPattern.MatchString(commit) {
		return fmt.Errorf("invalid commit")
	}
	gen, err := e.loadGeneration(service)
	if err != nil {
		return err
	}
	gen.Service = service
	if gen.Current == "" && previous != "" && previous != commit {
		gen.History = []string{previous}
	} else if gen.Current != "" && gen.Current != commit {
		history := []string{gen.Current}
		for _, existing := range gen.History {
			if existing == commit || existing == gen.Current {
				continue
			}
			history = append(history, existing)
		}
		if len(history) > 10 {
			history = history[:10]
		}
		gen.History = history
	}
	gen.Current = commit
	if len(gen.History) > 0 {
		gen.Previous = gen.History[0]
	} else {
		gen.Previous = ""
	}
	return e.saveGeneration(gen)
}

func (e *Engine) recordGenerationRollback(service, target string) error {
	gen, err := e.loadGeneration(service)
	if err != nil {
		return err
	}
	if target == "" {
		return fmt.Errorf("invalid rollback target")
	}
	var history []string
	for _, existing := range gen.History {
		if existing == target {
			continue
		}
		history = append(history, existing)
	}
	gen.Service = service
	gen.Current = target
	gen.History = history
	if len(history) > 0 {
		gen.Previous = history[0]
	} else {
		gen.Previous = ""
	}
	return e.saveGeneration(gen)
}

// LoadGeneration exposes a service's persisted generation state (used by
// tests and operators; not part of the socket API).
func (e *Engine) LoadGeneration(service string) (Generation, error) {
	return e.loadGeneration(service)
}

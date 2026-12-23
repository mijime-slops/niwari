package deployer

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EnvEntry is one parsed dotenv assignment.
type EnvEntry struct {
	Key   string
	Value string
	Line  int
}

// ParseEnvFile reads simple KEY=VALUE lines. It deliberately does not evaluate
// expansions or multiline values: the existing gateway.env uses plain
// single-line assignments. Errors never include the value.
func ParseEnvFile(path string) ([]EnvEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []EnvEntry
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			return nil, fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNo)
		}
		key := strings.TrimSpace(line[:idx])
		if !envNamePattern.MatchString(key) {
			return nil, fmt.Errorf("%s:%d: invalid variable name %q", path, lineNo, key)
		}
		if seen[key] {
			return nil, fmt.Errorf("%s:%d: duplicate variable %s", path, lineNo, key)
		}
		value := unquoteEnvValue(strings.TrimSpace(line[idx+1:]))
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%s:%d: value for %s must be a single line", path, lineNo, key)
		}
		seen[key] = true
		entries = append(entries, EnvEntry{Key: key, Value: value, Line: lineNo})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return entries, nil
}

func unquoteEnvValue(value string) string {
	if len(value) < 2 {
		return value
	}
	if (value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'') {
		quote := value[0]
		value = value[1 : len(value)-1]
		if quote == '"' {
			value = strings.ReplaceAll(value, `\"`, `"`)
			value = strings.ReplaceAll(value, `\\`, `\`)
		}
	}
	return value
}

// RenderEnv renders a systemd EnvironmentFile from static env values and
// secret references. Values must be single-line; errors name the key, never
// the value.
func RenderEnv(m *Manifest, secretValues map[string]string) (string, error) {
	lines := make([]string, 0, len(m.Env)+len(m.Secrets))
	for key, value := range m.Env {
		line, err := formatEnvLine(key, value)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)
	}
	for _, ref := range m.Secrets {
		value, ok := secretValues[ref.Env]
		if !ok {
			return "", fmt.Errorf("secret %s for %s is missing", ref.Name, ref.Env)
		}
		line, err := formatEnvLine(ref.Env, value)
		if err != nil {
			return "", err
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return "", nil
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func formatEnvLine(key, value string) (string, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", fmt.Errorf("value for %s must be a single line", key)
	}
	if value != "" && needsEnvQuoting(value) {
		escaped := strings.ReplaceAll(value, `\`, `\\`)
		escaped = strings.ReplaceAll(escaped, `"`, `\"`)
		return key + `="` + escaped + `"`, nil
	}
	return key + "=" + value, nil
}

func needsEnvQuoting(value string) bool {
	for _, r := range value {
		switch r {
		case ' ', '\t', '#', '"', '\'', '\\', ';':
			return true
		}
	}
	return false
}

// WriteFileAtomic writes data to path with mode 0600 via a temp file in the
// same directory, creating parent directories with mode 0700.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, mode)
}

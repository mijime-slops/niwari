package secretproxy

import (
	"fmt"
	"regexp"
	"strings"
)

// userEnvKeyPattern is the accepted syntax of a non-secret initial
// environment variable name: letters, digits and underscore, never starting
// with a digit.
var userEnvKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// reservedUserEnvKeys names variables the gateway itself injects or that
// would change how the container reaches the proxy or loads its CA. Initial
// user environment variables may not overwrite them.
var reservedUserEnvKeys = map[string]bool{
	"HOME":                    true,
	"PATH":                    true,
	"TMPDIR":                  true,
	"LD_PRELOAD":              true,
	"LD_LIBRARY_PATH":         true,
	"BASH_ENV":                true,
	"ENV":                     true,
	"XDG_CONFIG_HOME":         true,
	"XDG_DATA_HOME":           true,
	"XDG_STATE_HOME":          true,
	"XDG_CACHE_HOME":          true,
	"https_proxy":             true,
	"HTTPS_PROXY":             true,
	"http_proxy":              true,
	"HTTP_PROXY":              true,
	"all_proxy":               true,
	"ALL_PROXY":               true,
	"no_proxy":                true,
	"NO_PROXY":                true,
	"GIT_SSL_CAINFO":          true,
	"SSL_CERT_FILE":           true,
	"CURL_CA_BUNDLE":          true,
	"REQUESTS_CA_BUNDLE":      true,
	"NODE_EXTRA_CA_CERTS":     true,
	"NIWAC_CA_FILE":           true,
	"NIWARI_LLM_API_KEY":      true,
	"OPENCODE_PASSWORD":       true,
	"OPENCODE_CONFIG_CONTENT": true,
	"NIWARI_PORT":             true,
	"NIWARI_PUBLIC_URL":       true,
	"NIWARI_TRUSTED_HOST":     true,
}

// ReservedUserEnvKey reports whether key is owned by the gateway or proxy
// and therefore cannot be set as a user initial environment variable.
func ReservedUserEnvKey(key string) bool {
	return reservedUserEnvKeys[key]
}

// ValidateUserEnvKey validates a user initial environment variable name.
func ValidateUserEnvKey(key string) error {
	if key == "" || len(key) > 128 || !userEnvKeyPattern.MatchString(key) {
		return fmt.Errorf("environment variable name must contain only letters, digits and underscores and must not start with a digit")
	}
	if ReservedUserEnvKey(key) {
		return fmt.Errorf("environment variable %q is reserved", key)
	}
	return nil
}

// ValidateUserEnvValue validates a non-secret initial environment value. It
// must fit on one env-file line and stay small; values are stored and shown
// verbatim, so they must not be used for secrets.
func ValidateUserEnvValue(value string) error {
	if len(value) > 4096 {
		return fmt.Errorf("environment variable value is too long")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("environment variable value must be one line")
	}
	return nil
}

// ValidateUserEnvVar validates both parts of an initial environment variable.
func ValidateUserEnvVar(key, value string) error {
	if err := ValidateUserEnvKey(key); err != nil {
		return err
	}
	return ValidateUserEnvValue(value)
}

// ValidSecretName reports whether name is a valid registered secret name.
func ValidSecretName(name string) bool {
	return secretNamePattern.MatchString(name)
}

// ValidateSecretValue checks a secret value before encryption. The value is
// never included in errors or logs.
func ValidateSecretValue(value string) error {
	if value == "" {
		return fmt.Errorf("secret value is required")
	}
	if len(value) > 16384 {
		return fmt.Errorf("secret value is too long")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("secret value must not contain line breaks")
	}
	return nil
}

package manager

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mijime-slops/niwari/internal/config"
	"github.com/mijime-slops/niwari/internal/runtime"
	"github.com/mijime-slops/niwari/internal/secretproxy"
	"github.com/mijime-slops/niwari/internal/store"
)

// Host system CA bundle locations, in preference order. The container CA file
// keeps the niwac CA first (so niwac status fingerprinting still works) and
// appends the public roots so passthrough tunnels verify upstream certificates.
var systemRootBundlePaths = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/ssl/cert.pem",
}

func containerCAPEM(caPEM []byte) []byte {
	bundle := append([]byte(nil), caPEM...)
	if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
		bundle = append(bundle, '\n')
	}
	for _, path := range systemRootBundlePaths {
		roots, err := os.ReadFile(path)
		if err != nil || len(roots) == 0 {
			continue
		}
		bundle = append(bundle, roots...)
		if bundle[len(bundle)-1] != '\n' {
			bundle = append(bundle, '\n')
		}
		break
	}
	return bundle
}

func (m *Manager) spec(ctx context.Context, instance store.Instance, service store.Service, password string) (runtime.Spec, error) {
	llmKey, err := m.llmKeyForUser(ctx, instance.UserID)
	if err != nil {
		return runtime.Spec{}, fmt.Errorf("resolve LLM key for user %s: %w", instance.UserID, err)
	}
	return m.specWithKey(ctx, instance, service, password, llmKey)
}

func (m *Manager) specWithKey(ctx context.Context, instance store.Instance, service store.Service, password, llmKey string) (runtime.Spec, error) {
	def, ok := m.serviceDef(service.Name)
	if !ok {
		return runtime.Spec{}, fmt.Errorf("service %q is not configured", service.Name)
	}
	configFiles := make([]runtime.ConfigFile, 0, len(def.ConfigFiles))
	data := config.ConfigFileData{
		InstanceID:      instance.ID,
		LLMBaseURL:      m.cfg.LLMBaseURL,
		LLMAPIKey:       llmKey,
		LLMModel:        m.cfg.LLMModel,
		LLMModels:       m.cfg.LLMModels,
		LLMProviderName: m.cfg.LLMProviderName(),
	}
	for _, file := range def.ConfigFiles {
		content, err := file.Render(data)
		if err != nil {
			return runtime.Spec{}, fmt.Errorf("service %s: %w", service.Name, err)
		}
		configFiles = append(configFiles, runtime.ConfigFile{Target: file.Target, Content: content})
	}
	mounts := make([]runtime.Mount, 0, len(def.Mounts))
	for _, mount := range def.Mounts {
		mounts = append(mounts, runtime.Mount{Host: mount.Host, Target: mount.Target})
	}
	env := make(map[string]string, len(def.Env)+8)
	for key, value := range def.Env {
		env[key] = value
	}
	// Per-user initial environment variables apply to every instance of the
	// user and are injected at container create/start. Reserved gateway keys
	// are skipped even if an older row exists.
	if userEnv, err := m.store.ListUserEnvVars(ctx, instance.UserID); err != nil {
		m.log.Warn("load user initial environment failed", "user", instance.UserID, "error", err)
	} else {
		for _, v := range userEnv {
			if secretproxy.ReservedUserEnvKey(v.Key) || secretproxy.ValidateUserEnvVar(v.Key, v.Value) != nil {
				continue
			}
			env[v.Key] = v.Value
		}
	}
	if llmKey != "" {
		env["NIWARI_LLM_API_KEY"] = llmKey
	}
	if m.secretProxy != nil {
		if proxyURL := m.secretProxy.ClientURL(instance.UserID); proxyURL != "" {
			env["https_proxy"] = proxyURL
			env["HTTPS_PROXY"] = proxyURL
			env["GIT_SSL_CAINFO"] = secretproxy.CAContainerPath
			env["SSL_CERT_FILE"] = secretproxy.CAContainerPath
			env["CURL_CA_BUNDLE"] = secretproxy.CAContainerPath
			env["REQUESTS_CA_BUNDLE"] = secretproxy.CAContainerPath
			env["NODE_EXTRA_CA_CERTS"] = secretproxy.CAContainerPath
			env["NIWAC_CA_FILE"] = secretproxy.CAContainerPath
			// Local loopback services must not be sent through the host
			// proxy; other destinations go through route interception or the
			// configured passthrough allow-list.
			env["no_proxy"] = "localhost,127.0.0.1,::1"
			env["NO_PROXY"] = "localhost,127.0.0.1,::1"
			configFiles = append(configFiles, runtime.ConfigFile{Target: secretproxy.CAContainerPath, Content: string(containerCAPEM(m.secretProxy.CAPEM())), Mode: 0o644})
		}
	}
	return runtime.Spec{
		InstanceID: instance.ID, UserID: instance.UserID, ServiceID: instance.ServiceID, ServiceName: service.Name,
		ContainerName: instance.ContainerName, VolumeName: instance.VolumeName, NetworkName: instance.NetworkName,
		Image: service.Image, Port: service.Port, BackendPassword: password,
		ServicePath: def.Path, ServiceAuth: def.Auth,
		HealthMethod: def.HealthMethod, HealthPath: def.HealthPath, HealthAuth: def.HealthAuth,
		TokenPattern: def.TokenPattern, Command: def.Command, Env: env, Workdir: def.Workdir,
		TmpExec:     def.TmpExec,
		ConfigFiles: configFiles, Mounts: mounts,
		LLMBaseURL: m.cfg.LLMBaseURL, LLMAPIKey: llmKey, LLMModel: m.cfg.LLMModel, LLMModels: m.cfg.LLMModels,
		LLMProviderName:         m.cfg.LLMProviderName(),
		LLMNetwork:              m.cfg.LLMNetwork,
		OpenCodeWorktreeDir:     m.cfg.OpenCodeWorktreeDir,
		OpenCodeDisableTerminal: m.cfg.OpenCodeDisableTerminal,
		NiwacBin:                m.cfg.NiwacBin,
		BaseURL:                 m.cfg.BaseURL, ConfigDir: filepath.Join(filepath.Dir(m.cfg.DBPath), "instances", instance.ID), SharedDir: m.cfg.SharedDir,
		Memory: m.cfg.Memory, CPUs: m.cfg.CPUs, PIDs: m.cfg.PIDs,
	}, nil
}

// specForInstance rebuilds the runtime spec for an existing instance.
func (m *Manager) specForInstance(ctx context.Context, instance store.Instance) (runtime.Spec, error) {
	password, err := m.cipher.Decrypt(instance.BackendPasswordEnc)
	if err != nil {
		return runtime.Spec{}, err
	}
	service, err := m.store.GetService(ctx, instance.ServiceID)
	if err != nil {
		return runtime.Spec{}, err
	}
	return m.spec(ctx, instance, service, password)
}

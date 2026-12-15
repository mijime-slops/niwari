package config

import (
	"testing"
	"time"
)

func TestDeployConfigDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.DeployEnabled() {
		t.Fatal("deploy integration enabled by default")
	}
	if cfg.DeployCaller != "niwari" {
		t.Fatalf("caller = %q", cfg.DeployCaller)
	}
	if cfg.DeployTimeout != 15*time.Second {
		t.Fatalf("timeout = %v", cfg.DeployTimeout)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config rejected: %v", err)
	}

	cfg.DeployTokenFile = "/home/user/.config/niwari-deployer/niwari.token"
	if err := cfg.Validate(); err == nil {
		t.Fatal("token file without socket accepted")
	}

	cfg.DeployTokenFile = ""
	cfg.DeploySocket = "relative.sock"
	cfg.DeployTokenFile = "/home/user/.config/niwari-deployer/niwari.token"
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative socket accepted")
	}

	cfg.DeploySocket = "/run/user/1000/niwari-deployer/deployer.sock"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid deploy config rejected: %v", err)
	}
	cfg.DeployTokenFile = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("missing token file accepted")
	}
	cfg.DeployTokenFile = "/home/user/.config/niwari-deployer/niwari.token"
	cfg.DeployCaller = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty caller accepted")
	}
	cfg.DeployCaller = "niwari"
	cfg.DeployTimeout = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero timeout accepted")
	}
}

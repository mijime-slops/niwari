package runtime

import (
	"context"
	"fmt"
)

type Status string

const (
	StatusRunning Status = "running"
	StatusStopped Status = "stopped"
	StatusMissing Status = "missing"
	StatusFailed  Status = "failed"
)

type Spec struct {
	InstanceID      string
	UserID          string
	ServiceID       string
	ContainerName   string
	VolumeName      string
	NetworkName     string
	Image           string
	Port            int
	BackendPassword string
	LLMBaseURL      string
	LLMAPIKey       string
	LLMModel        string
	Memory          string
	CPUs            string
	PIDs            int
}

// Runtime returns a loopback host:port endpoint for a running container.
// Rootless Podman publishes only to 127.0.0.1 so the gateway can reach it.
type Runtime interface {
	Ensure(context.Context, Spec) (string, error)
	Start(context.Context, string) (string, error)
	Stop(context.Context, string) error
	Inspect(context.Context, string) (Status, string, error)
	Delete(context.Context, Spec) error
}

func NormalizeStatus(status string) Status {
	switch status {
	case "running":
		return StatusRunning
	case "exited", "created", "configured", "paused", "restarting", "removing":
		return StatusStopped
	case "":
		return StatusMissing
	default:
		return StatusFailed
	}
}

func ValidateSpec(spec Spec) error {
	if spec.InstanceID == "" || spec.UserID == "" || spec.ServiceID == "" {
		return fmt.Errorf("instance, user and service IDs are required")
	}
	if spec.ContainerName == "" || spec.VolumeName == "" || spec.NetworkName == "" {
		return fmt.Errorf("container, volume and network names are required")
	}
	if spec.Image == "" || spec.Port <= 0 || spec.Port > 65535 {
		return fmt.Errorf("invalid image or port")
	}
	if spec.BackendPassword == "" {
		return fmt.Errorf("backend password is required")
	}
	if spec.LLMBaseURL != "" && (spec.LLMAPIKey == "" || spec.LLMModel == "") {
		return fmt.Errorf("LLM API key and model are required when LLM base URL is set")
	}
	return nil
}

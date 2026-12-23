package runtime

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func CheckHealth(ctx context.Context, spec Spec, endpoint string) error {
	method := strings.ToUpper(strings.TrimSpace(spec.HealthMethod))
	path := spec.HealthPath
	if method == "" {
		method = http.MethodGet
	}
	if path == "" {
		path = "/api/info"
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+endpoint+path, nil)
	if err != nil {
		return err
	}
	if spec.HealthAuth && spec.Auth() == ServiceAuthBasic {
		req.SetBasicAuth(spec.ServiceName, spec.BackendPassword)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("health check returned %s", resp.Status)
	}
	return nil
}

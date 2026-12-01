package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestInitDisabledWithoutEndpoint(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OTEL_SERVICE_NAME", "")

	tel, err := Init(context.Background(), discardLogger())
	if err != nil {
		t.Fatalf("Init without endpoint: %v", err)
	}
	if tel == nil {
		t.Fatal("Init returned a nil Telemetry")
	}
	if tel.Enabled() {
		t.Fatal("telemetry must be disabled without OTEL_EXPORTER_OTLP_ENDPOINT")
	}
	if Enabled() {
		t.Fatal("package helpers must be disabled without an endpoint")
	}

	// The disabled path must pass handlers and transports through untouched.
	called := false
	handler := HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}), "niwari")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/niwari/login", nil))
	if !called {
		t.Fatal("wrapped handler was not called")
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}
	if transport := HTTPTransport(nil); transport != nil {
		t.Fatal("disabled HTTPTransport must return its nil base unchanged")
	}

	// Multiple shutdowns and a nil receiver are safe.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := tel.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := tel.Shutdown(ctx); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	var nilTel *Telemetry
	if err := nilTel.Shutdown(ctx); err != nil {
		t.Fatalf("nil Shutdown: %v", err)
	}
	if Enabled() {
		t.Fatal("shutdown must leave helpers disabled")
	}
}

func TestInitBuildsProvidersWithEndpoint(t *testing.T) {
	// Nothing is listening here; building exporters and providers must not
	// connect. Swap the periodic reader for a manual one so the forced final
	// collection on shutdown does not export anything either.
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
	t.Setenv("OTEL_SERVICE_NAME", "niwari-test")
	originalReader := newMetricReader
	newMetricReader = func(sdkmetric.Exporter) sdkmetric.Reader {
		return sdkmetric.NewManualReader()
	}
	t.Cleanup(func() { newMetricReader = originalReader })

	tel, err := Init(context.Background(), discardLogger())
	if err != nil {
		t.Fatalf("Init with endpoint: %v", err)
	}
	if !tel.Enabled() || !Enabled() {
		t.Fatal("telemetry must be enabled when an endpoint is configured")
	}
	if tel.tracerProvider == nil {
		t.Fatal("trace provider was not built")
	}
	if tel.meterProvider == nil {
		t.Fatal("meter provider was not built")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tel.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if Enabled() {
		t.Fatal("shutdown must leave helpers disabled")
	}
}

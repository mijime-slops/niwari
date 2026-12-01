// Package telemetry wires OpenTelemetry tracing and metrics into Niwari.
//
// Instrumentation is enabled only when OTEL_EXPORTER_OTLP_ENDPOINT is set.
// Without it, Init returns a disabled instance, every helper in this package
// passes handlers and transports through untouched, and no SDK providers are
// installed. The gateway therefore keeps both its behavior and its overhead
// when telemetry is not configured.
package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	runtimemetrics "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

const (
	// defaultServiceName is used when OTEL_SERVICE_NAME is empty.
	defaultServiceName = "niwari"
	// instrumentationName identifies Niwari's own spans.
	instrumentationName = "github.com/mijime-slops/niwari/internal/telemetry"
)

// enabled is read by every helper on the hot path. It only becomes true once
// Init has installed working providers.
var enabled atomic.Bool

// newMetricReader builds the reader used by the meter provider. It is a
// variable so tests can swap in a reader that does not export on shutdown.
var newMetricReader = func(exporter sdkmetric.Exporter) sdkmetric.Reader {
	return sdkmetric.NewPeriodicReader(exporter)
}

// Enabled reports whether the package helpers are active. It is false until a
// successful Init and becomes false again on Shutdown.
func Enabled() bool {
	return enabled.Load()
}

// Telemetry owns the providers created by Init. A nil or disabled instance is
// safe to shut down.
type Telemetry struct {
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider

	once        sync.Once
	shutdownErr error
}

// Init builds OTLP/HTTP trace and metric exporters and installs them as the
// global OpenTelemetry providers, then starts the runtime metrics
// instrumentation. Logs are deliberately left on the existing slog→stderr
// path.
//
// When OTEL_EXPORTER_OTLP_ENDPOINT is unset Init succeeds without touching any
// global provider or starting any exporter. Any construction failure is
// returned to the caller before the enabled flag is set, so a partially built
// setup never instruments anything.
func Init(ctx context.Context, logger *slog.Logger) (*Telemetry, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) == "" {
		enabled.Store(false)
		return &Telemetry{}, nil
	}

	serviceName := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(semconv.ServiceName(serviceName)))
	if err != nil {
		return nil, fmt.Errorf("build resource: %w", err)
	}

	traceExporter, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, fmt.Errorf("create OTLP trace exporter: %w", err)
	}
	tracerProvider := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExporter),
		sdktrace.WithResource(res),
	)

	metricExporter, err := otlpmetrichttp.New(ctx)
	if err != nil {
		_ = shutdownProviders(context.Background(), tracerProvider, nil)
		return nil, fmt.Errorf("create OTLP metric exporter: %w", err)
	}
	meterProvider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(newMetricReader(metricExporter)),
		sdkmetric.WithResource(res),
	)

	// Runtime instrumentation takes the meter provider explicitly so a
	// failure here leaves the global providers untouched.
	if err := runtimemetrics.Start(runtimemetrics.WithMeterProvider(meterProvider)); err != nil {
		_ = shutdownProviders(context.Background(), tracerProvider, meterProvider)
		return nil, fmt.Errorf("start runtime metrics: %w", err)
	}

	otel.SetTracerProvider(tracerProvider)
	otel.SetMeterProvider(meterProvider)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		logger.Warn("opentelemetry error", "error", err)
	}))

	enabled.Store(true)
	return &Telemetry{tracerProvider: tracerProvider, meterProvider: meterProvider}, nil
}

// Enabled reports whether Init installed working providers. When it returns
// false the helpers below do no work at all.
func (t *Telemetry) Enabled() bool {
	return t != nil && (t.tracerProvider != nil || t.meterProvider != nil)
}

// Shutdown flushes and closes the providers. It is idempotent and safe to call
// on a nil receiver, which is what the disabled path returns. The caller owns
// the timeout.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	t.once.Do(func() {
		enabled.Store(false)
		t.shutdownErr = shutdownProviders(ctx, t.tracerProvider, t.meterProvider)
	})
	return t.shutdownErr
}

func shutdownProviders(ctx context.Context, tracer *sdktrace.TracerProvider, meter *sdkmetric.MeterProvider) error {
	var errs []error
	if tracer != nil {
		errs = append(errs, tracer.Shutdown(ctx))
	}
	if meter != nil {
		errs = append(errs, meter.Shutdown(ctx))
	}
	return errors.Join(errs...)
}

// HTTPHandler wraps an inbound handler with otelhttp when telemetry is enabled.
// otelhttp names the resulting span from the ServeMux pattern ("GET /path"),
// so route labels stay bounded instead of using raw request paths. The extra
// wrapper records that route as an attribute on the span as well.
func HTTPHandler(next http.Handler, operation string) http.Handler {
	if !enabled.Load() {
		return next
	}
	return otelhttp.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if r.Pattern == "" {
				return
			}
			trace.SpanFromContext(r.Context()).SetAttributes(semconv.HTTPRoute(r.Pattern))
		}()
		next.ServeHTTP(w, r)
	}), operation)
}

// HTTPTransport wraps an outbound transport with otelhttp so client spans are
// created and trace context is injected into proxied requests. A nil base is
// passed through as nil in the disabled case, preserving ReverseProxy's
// default transport.
func HTTPTransport(base http.RoundTripper) http.RoundTripper {
	if !enabled.Load() {
		return base
	}
	return otelhttp.NewTransport(base)
}

// StartInstanceSpan traces one instance lifecycle operation. The returned end
// function records the result and ends the span; it must be called exactly
// once. With telemetry disabled it returns the context unchanged and a no-op
// end function.
func StartInstanceSpan(ctx context.Context, operation, instanceID, serviceID, userID string) (context.Context, func(error)) {
	if !enabled.Load() {
		return ctx, func(error) {}
	}
	ctx, span := otel.Tracer(instrumentationName).Start(ctx, operation, trace.WithAttributes(
		attribute.String("niwari.instance.id", instanceID),
		attribute.String("niwari.service.id", serviceID),
		attribute.String("niwari.user.id", userID),
	))
	return ctx, func(err error) {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
	}
}

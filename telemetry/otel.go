// Package telemetry instrumenta ARTEX con OpenTelemetry (Fase 2). Emite trazas y
// métricas por OTLP a un OpenTelemetry Collector, que las reparte a Splunk, Wazuh
// y lo que se añada después (ver docs/integrations/opentelemetry.md).
//
// Todo está detrás de un interruptor: si ARTEX_OTEL no está activado, Init no
// monta nada y las funciones de instrumentación (StartToolSpan, RecordFinding)
// son no-ops sin coste. Así el modo MCP y el autónomo funcionan igual con o sin
// telemetría.
//
// Variables de entorno (estándar OTEL):
//
//	ARTEX_OTEL=1                      activa la telemetría
//	OTEL_EXPORTER_OTLP_ENDPOINT=...   p. ej. http://otel-collector:4318
//	OTEL_RESOURCE_ATTRIBUTES=...      p. ej. deployment.environment=pentest-lab
package telemetry

import (
	"context"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

var (
	enabled  bool
	tracer   trace.Tracer
	findings metric.Int64Counter
	toolDur  metric.Float64Histogram
)

// enabledFromEnv reporta si ARTEX_OTEL pide activar la telemetría.
func enabledFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_OTEL"))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

// Init monta los proveedores OTel (trazas y métricas) si ARTEX_OTEL está activo.
// Devuelve una función de cierre que vacía y apaga los proveedores; si la
// telemetría está desactivada, devuelve un cierre no-op.
func Init(ctx context.Context, serviceName, version string) (shutdown func(context.Context) error, err error) {
	noop := func(context.Context) error { return nil }
	if !enabledFromEnv() {
		return noop, nil
	}

	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(serviceName),
		semconv.ServiceVersion(version),
	))
	if err != nil {
		return noop, err
	}

	// Trazas (OTLP/HTTP; el endpoint se lee de OTEL_EXPORTER_OTLP_ENDPOINT).
	traceExp, err := otlptracehttp.New(ctx)
	if err != nil {
		return noop, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExp),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)

	// Métricas (OTLP/HTTP, lector periódico).
	metricExp, err := otlpmetrichttp.New(ctx)
	if err != nil {
		_ = tp.Shutdown(ctx)
		return noop, err
	}
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)),
		sdkmetric.WithResource(res),
	)
	otel.SetMeterProvider(mp)

	tracer = tp.Tracer("github.com/Autumn-27/artex/mcpserver")
	meter := mp.Meter("github.com/Autumn-27/artex/mcpserver")
	findings, _ = meter.Int64Counter(
		"artex.findings.count",
		metric.WithDescription("Número de findings registrados, por severidad."),
	)
	toolDur, _ = meter.Float64Histogram(
		"artex.toolcall.duration",
		metric.WithDescription("Duración de cada tool call MCP en milisegundos."),
		metric.WithUnit("ms"),
	)
	enabled = true

	return func(c context.Context) error {
		err1 := tp.Shutdown(c)
		err2 := mp.Shutdown(c)
		if err1 != nil {
			return err1
		}
		return err2
	}, nil
}

// StartToolSpan abre un span para una llamada a herramienta MCP y devuelve una
// función de cierre que registra el error (si lo hay) y la duración. No-op si la
// telemetría está desactivada.
func StartToolSpan(ctx context.Context, toolName string) (context.Context, func(err error)) {
	if !enabled || tracer == nil {
		return ctx, func(error) {}
	}
	start := time.Now()
	ctx, span := tracer.Start(ctx, "mcp.tool_call",
		trace.WithAttributes(attribute.String("artex.tool.name", toolName)),
	)
	return ctx, func(err error) {
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
		if toolDur != nil {
			toolDur.Record(ctx, float64(time.Since(start).Milliseconds()),
				metric.WithAttributes(attribute.String("artex.tool.name", toolName)))
		}
	}
}

// RecordFinding incrementa el contador de findings por severidad. No-op si la
// telemetría está desactivada.
func RecordFinding(ctx context.Context, severity string) {
	if !enabled || findings == nil {
		return
	}
	findings.Add(ctx, 1, metric.WithAttributes(attribute.String("artex.finding.severity", severity)))
}

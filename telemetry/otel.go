// Package telemetry instrumenta ARTEX con OpenTelemetry (Fase 2). Emite trazas y
// métricas por OTLP a un OpenTelemetry Collector, que las reparte a Splunk, Wazuh
// y lo que se añada después (ver docs/integrations/opentelemetry.md).
//
// Todo está detrás de un interruptor: si ARTEX_OTEL no está activado, Init no
// monta nada y las funciones de instrumentación (StartToolSpan, RecordFinding)
// son no-ops sin coste. Así el modo MCP y el autónomo funcionan igual con o sin
// telemetría. Encendido, la exportación es por lotes (asíncrona), así que no
// añade latencia al camino caliente de las tool calls.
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

// shutdownTimeout acota el apagado: un Collector caído o ausente no debe poder
// colgar la salida de serve-mcp esperando a vaciar los lotes.
const shutdownTimeout = 5 * time.Second

// toolDurationBucketsMs son los límites (en ms) del histograma de duración de
// tool calls. Las tools MCP son operaciones de BD (sub-segundo casi siempre);
// estos buckets dan resolución donde importa y acotan la memoria por serie,
// en vez de los buckets por defecto del SDK (pensados para segundos).
var toolDurationBucketsMs = []float64{1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000}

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
// Devuelve una función de cierre que vacía y apaga los proveedores (con timeout
// propio); si la telemetría está desactivada, devuelve un cierre no-op.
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

	// Métricas (OTLP/HTTP, lector periódico) con buckets explícitos para la
	// duración de tool calls.
	metricExp, err := otlpmetrichttp.New(ctx)
	if err != nil {
		_ = shutdownWithTimeout(ctx, tp.Shutdown)
		return noop, err
	}
	durationView := sdkmetric.NewView(
		sdkmetric.Instrument{Name: "artex.toolcall.duration"},
		sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
			Boundaries: toolDurationBucketsMs,
		}},
	)
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExp)),
		sdkmetric.WithResource(res),
		sdkmetric.WithView(durationView),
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
		err1 := shutdownWithTimeout(c, tp.Shutdown)
		err2 := shutdownWithTimeout(c, mp.Shutdown)
		if err1 != nil {
			return err1
		}
		return err2
	}, nil
}

// shutdownWithTimeout ejecuta fn con un contexto acotado, para que un exportador
// que no puede contactar con el Collector no bloquee la salida.
func shutdownWithTimeout(parent context.Context, fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(parent, shutdownTimeout)
	defer cancel()
	return fn(ctx)
}

// StartToolSpan abre un span para una llamada a herramienta MCP y devuelve una
// función de cierre que registra el estado (OK o error) y la duración. No-op si
// la telemetría está desactivada.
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
		} else {
			span.SetStatus(codes.Ok, "")
		}
		span.End()
		if toolDur != nil {
			toolDur.Record(ctx, float64(time.Since(start).Milliseconds()),
				metric.WithAttributes(attribute.String("artex.tool.name", toolName)))
		}
	}
}

// RecordFinding incrementa el contador de findings por severidad y, si hay un
// span activo en el contexto, le anota la severidad. No-op si la telemetría está
// desactivada.
func RecordFinding(ctx context.Context, severity string) {
	if !enabled || findings == nil {
		return
	}
	findings.Add(ctx, 1, metric.WithAttributes(attribute.String("artex.finding.severity", severity)))
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("artex.finding.severity", severity))
}

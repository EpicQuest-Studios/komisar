import { monitorEventLoopDelay } from "node:perf_hooks";
import v8 from "node:v8";

type IntervalHistogram = ReturnType<typeof monitorEventLoopDelay>;
import type { Histogram, Meter } from "@opentelemetry/api";
import { OTLPMetricExporter } from "@opentelemetry/exporter-metrics-otlp-http";
import {
  defaultResource,
  detectResources,
  envDetector,
  resourceFromAttributes,
} from "@opentelemetry/resources";
import {
  MeterProvider,
  MetricReader,
  PeriodicExportingMetricReader,
} from "@opentelemetry/sdk-metrics";
import { tableCounts, type Db } from "@komisar/db";

const HTTP_DURATION_BUCKETS = [
  0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10,
];
const DEFAULT_EXPORT_INTERVAL_MS = 15_000;
const DB_CHECK_CACHE_TTL_MS = 5_000;

interface OtelState {
  provider: MeterProvider;
  httpServerDuration: Histogram;
  httpClientDuration: Histogram;
  eventLoopDelay: IntervalHistogram;
}

let state: OtelState | null = null;

export interface OtelMetricsHandle {
  enabled: boolean;
  forceFlush(): Promise<void>;
  shutdown(): Promise<void>;
}

export interface InitOtelMetricsOptions {
  db?: Db;
  isDraining?: () => boolean;
  /** Override the metric reader (used by tests with InMemoryMetricExporter). */
  metricReader?: MetricReader;
  env?: NodeJS.ProcessEnv;
}

/** Return true when OTLP metrics export should start from environment config. */
export function isOtelMetricsEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  if (env.OTEL_SDK_DISABLED?.trim().toLowerCase() === "true") return false;
  if (env.NODE_ENV === "test") return false;
  const endpoint =
    env.OTEL_EXPORTER_OTLP_METRICS_ENDPOINT?.trim() ||
    env.OTEL_EXPORTER_OTLP_ENDPOINT?.trim();
  return Boolean(endpoint);
}

function parseExportIntervalMs(env: NodeJS.ProcessEnv): number {
  const raw = env.OTEL_METRIC_EXPORT_INTERVAL?.trim();
  if (!raw) return DEFAULT_EXPORT_INTERVAL_MS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 1_000 ? parsed : DEFAULT_EXPORT_INTERVAL_MS;
}

function registerRuntimeAndDbGauges(
  meter: Meter,
  eventLoopDelay: IntervalHistogram,
  db?: Db,
  isDraining?: () => boolean,
): void {
  meter
    .createObservableGauge("v8js.memory.heap.used", {
      description: "V8 heap memory currently used.",
      unit: "By",
    })
    .addCallback((result) => {
      result.observe(process.memoryUsage().heapUsed);
    });

  meter
    .createObservableGauge("v8js.memory.heap.limit", {
      description: "V8 heap memory size limit.",
      unit: "By",
    })
    .addCallback((result) => {
      result.observe(v8.getHeapStatistics().heap_size_limit);
    });

  meter
    .createObservableGauge("nodejs.eventloop.delay.mean", {
      description: "Mean Node.js event loop delay.",
      unit: "s",
    })
    .addCallback((result) => {
      const meanNs = eventLoopDelay.mean;
      result.observe(Number.isFinite(meanNs) ? meanNs / 1e9 : 0);
    });

  meter
    .createObservableGauge("nodejs.eventloop.delay.p99", {
      description: "99th percentile Node.js event loop delay.",
      unit: "s",
    })
    .addCallback((result) => {
      const p99Ns = eventLoopDelay.percentile(99);
      result.observe(Number.isFinite(p99Ns) ? p99Ns / 1e9 : 0);
    });

  if (db) {
    let lastCheckedAt = 0;
    let lastDbUp = 0;
    meter
      .createObservableGauge("komisar.db.up", {
        description: "Whether the configured database is readable (1 = up, 0 = down).",
        unit: "1",
      })
      .addCallback(async (result) => {
        const now = Date.now();
        if (now - lastCheckedAt >= DB_CHECK_CACHE_TTL_MS) {
          try {
            await tableCounts(db, now);
            lastDbUp = 1;
          } catch {
            lastDbUp = 0;
          }
          lastCheckedAt = now;
        }
        result.observe(lastDbUp);
      });
  }

  if (isDraining) {
    meter
      .createObservableGauge("komisar.draining", {
        description: "Whether the API process is draining for graceful shutdown.",
        unit: "1",
      })
      .addCallback((result) => {
        result.observe(isDraining() ? 1 : 0);
      });
  }
}

/**
 * Initialize OpenTelemetry metrics export when an OTLP endpoint (or a custom
 * MetricReader in tests) is configured. No-ops safely otherwise.
 */
export async function initOtelMetrics(
  options: InitOtelMetricsOptions = {},
): Promise<OtelMetricsHandle> {
  const env = options.env ?? process.env;
  if (!options.metricReader && !isOtelMetricsEnabled(env)) {
    return {
      enabled: false,
      async forceFlush() {},
      async shutdown() {},
    };
  }

  if (state) {
    await shutdownOtelMetrics();
  }

  const reader =
    options.metricReader ??
    new PeriodicExportingMetricReader({
      exporter: new OTLPMetricExporter(),
      exportIntervalMillis: parseExportIntervalMs(env),
    });

  const resource = defaultResource()
    .merge(resourceFromAttributes({ "service.name": "komisar-api" }))
    .merge(detectResources({ detectors: [envDetector] }));

  const provider = new MeterProvider({ resource, readers: [reader] });
  const meter = provider.getMeter("komisar-api");

  const httpServerDuration = meter.createHistogram("http.server.request.duration", {
    description: "Duration of HTTP server requests.",
    unit: "s",
    advice: { explicitBucketBoundaries: HTTP_DURATION_BUCKETS },
  });

  const httpClientDuration = meter.createHistogram("http.client.request.duration", {
    description: "Duration of outbound HTTP client requests.",
    unit: "s",
    advice: { explicitBucketBoundaries: HTTP_DURATION_BUCKETS },
  });

  const eventLoopDelay = monitorEventLoopDelay({ resolution: 20 });
  eventLoopDelay.enable();

  registerRuntimeAndDbGauges(meter, eventLoopDelay, options.db, options.isDraining);

  state = {
    provider,
    httpServerDuration,
    httpClientDuration,
    eventLoopDelay,
  };

  return {
    enabled: true,
    forceFlush: () => provider.forceFlush(),
    shutdown: () => shutdownOtelMetrics(),
  };
}

/** Flush and shut down the active OpenTelemetry MeterProvider, if any. */
export async function shutdownOtelMetrics(): Promise<void> {
  const current = state;
  if (!current) return;
  state = null;
  current.eventLoopDelay.disable();
  await current.provider.shutdown();
}

/** Record an inbound HTTP server request duration when OTel metrics are active. */
export function recordHttpServerRequest(input: {
  method: string;
  route: string;
  status: number;
  durationSeconds: number;
}): void {
  if (!state) return;
  state.httpServerDuration.record(input.durationSeconds, {
    "http.request.method": input.method,
    "http.route": input.route,
    "http.response.status_code": input.status,
  });
}

/** Record an outbound HTTP client request duration when OTel metrics are active. */
export function recordHttpClientRequest(input: {
  method: string;
  serverAddress: string;
  route: string;
  durationSeconds: number;
  status?: number;
  errorType?: string;
}): void {
  if (!state) return;
  const attrs: Record<string, string | number> = {
    "http.request.method": input.method,
    "server.address": input.serverAddress,
    "http.route": input.route,
  };
  if (input.status !== undefined) {
    attrs["http.response.status_code"] = input.status;
  }
  if (input.errorType) {
    attrs["error.type"] = input.errorType;
  }
  state.httpClientDuration.record(input.durationSeconds, attrs);
}

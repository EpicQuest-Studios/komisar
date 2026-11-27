import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  PeriodicExportingMetricReader,
} from "@opentelemetry/sdk-metrics";
import { WebhookEmailProvider } from "../src/lib/email.js";
import { initOtelMetrics, isOtelMetricsEnabled, shutdownOtelMetrics } from "../src/lib/otel.js";
import { createTestHarness } from "./helpers.js";

describe("OpenTelemetry metrics", () => {
  afterEach(async () => {
    vi.restoreAllMocks();
    await shutdownOtelMetrics();
  });

  it("enables OTLP export only when KOMISAR_OTEL=enabled outside test/disabled mode", () => {
    expect(isOtelMetricsEnabled({ NODE_ENV: "production" })).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        KOMISAR_OTEL: "disabled",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        KOMISAR_OTEL: "enabled",
      }),
    ).toBe(true);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        KOMISAR_OTEL: "ENABLED",
        OTEL_EXPORTER_OTLP_ENDPOINT: "http://collector:4318",
      }),
    ).toBe(true);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "production",
        KOMISAR_OTEL: "enabled",
        OTEL_SDK_DISABLED: "true",
      }),
    ).toBe(false);
    expect(
      isOtelMetricsEnabled({
        NODE_ENV: "test",
        KOMISAR_OTEL: "enabled",
      }),
    ).toBe(false);
  });

  it("records http server, http client, runtime, and db metrics", async () => {
    const h = await createTestHarness();
    const exporter = new InMemoryMetricExporter(AggregationTemporality.CUMULATIVE);
    const reader = new PeriodicExportingMetricReader({
      exporter,
      exportIntervalMillis: 60_000,
    });

    try {
      const otel = await initOtelMetrics({
        db: h.db,
        isDraining: () => false,
        metricReader: reader,
      });
      expect(otel.enabled).toBe(true);

      const res = await h.app.request("http://test.local/healthz");
      expect(res.status).toBe(200);

      vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
        new Response(null, { status: 202 }),
      );
      const email = new WebhookEmailProvider("https://mailer.internal/hooks/komisar");
      await email.sendOtp({
        to: "user@example.com",
        subject: "Code",
        text: "123456",
      });

      await otel.forceFlush();

      const metrics = exporter
        .getMetrics()
        .flatMap((rm) => rm.scopeMetrics.flatMap((sm) => sm.metrics));
      const byName = new Map(metrics.map((m) => [m.descriptor.name, m]));

      const serverDuration = byName.get("http.server.request.duration");
      expect(serverDuration).toBeDefined();
      expect(
        serverDuration?.dataPoints.some(
          (dp) =>
            dp.attributes["http.request.method"] === "GET" &&
            dp.attributes["http.route"] === "/healthz" &&
            dp.attributes["http.response.status_code"] === 200,
        ),
      ).toBe(true);

      const clientDuration = byName.get("http.client.request.duration");
      expect(clientDuration).toBeDefined();
      expect(
        clientDuration?.dataPoints.some(
          (dp) =>
            dp.attributes["http.request.method"] === "POST" &&
            dp.attributes["server.address"] === "mailer.internal" &&
            dp.attributes["http.route"] === "/hooks/komisar" &&
            dp.attributes["http.response.status_code"] === 202,
        ),
      ).toBe(true);

      expect(byName.get("v8js.memory.heap.used")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("v8js.memory.heap.limit")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("nodejs.eventloop.delay.mean")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("nodejs.eventloop.delay.p99")?.dataPoints.length).toBeGreaterThan(0);
      expect(byName.get("komisar.db.up")?.dataPoints[0]?.value).toBe(1);
      expect(byName.get("komisar.draining")?.dataPoints[0]?.value).toBe(0);
    } finally {
      await shutdownOtelMetrics();
      await h.db.close();
    }
  });
});

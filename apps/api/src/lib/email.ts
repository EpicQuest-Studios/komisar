import type { Env } from "@komisar/config";
import { recordHttpClientRequest } from "./otel.js";

export interface EmailMessage {
  to: string;
  subject: string;
  text: string;
  html?: string | undefined;
  from?: string | undefined;
  userId?: string | undefined;
  otp?: string | undefined;
  token?: string | undefined;
}

export interface EmailProvider {
  readonly name: "disabled" | "console" | "webhook";
  sendOtp(message: EmailMessage): Promise<void>;
  sendRecoveryNotice(message: EmailMessage): Promise<void>;
}

/** Explicit no-op provider for deployments where email is disabled. */
export class DisabledEmailProvider implements EmailProvider {
  readonly name = "disabled" as const;
  async sendOtp(_message: EmailMessage): Promise<void> {}
  async sendRecoveryNotice(_message: EmailMessage): Promise<void> {}
}

/** Development delivery adapter: emits a redacted delivery event to the process console.
 *  Use only locally; production deployments should use webhook delivery. */
export class ConsoleEmailProvider implements EmailProvider {
  readonly name = "console" as const;
  constructor(private readonly from?: string | undefined) {}

  private async emit(kind: string, message: EmailMessage): Promise<void> {
    const { otp, token, ...publicMessage } = message;
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "info",
        service: "komisar-email",
        provider: "console",
        kind,
        message: {
          ...publicMessage,
          from: message.from ?? this.from,
          ...(otp === undefined ? {} : { otp: "[redacted]" }),
          ...(token === undefined ? {} : { token: "[redacted]" }),
        },
      }),
    );
  }

  async sendOtp(message: EmailMessage): Promise<void> {
    return this.emit("otp", message);
  }
  async sendRecoveryNotice(message: EmailMessage): Promise<void> {
    return this.emit("recovery_notice", message);
  }
}

/** HTTP webhook adapter — intentionally generic so operators can bridge SES,
 *  Postmark, Resend, transactional-email workers, or internal mail infrastructure. */
export class WebhookEmailProvider implements EmailProvider {
  readonly name = "webhook" as const;
  constructor(
    private readonly webhookUrl: string,
    private readonly from?: string | undefined,
  ) {}

  private async post(kind: string, message: EmailMessage): Promise<void> {
    const parsedUrl = new URL(this.webhookUrl);
    const start = performance.now();
    let status: number | undefined;
    let errorType: string | undefined;
    try {
      const res = await fetch(this.webhookUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind,
          message: {
            ...message,
            from: message.from ?? this.from,
          },
        }),
        redirect: "error",
        signal: AbortSignal.timeout(8_000),
      });
      status = res.status;
      if (!res.ok) {
        errorType = String(res.status);
        throw new Error(`email webhook returned HTTP ${res.status}`);
      }
    } catch (err) {
      if (!errorType) {
        errorType = err instanceof Error ? err.name : "Error";
      }
      throw err;
    } finally {
      recordHttpClientRequest({
        method: "POST",
        serverAddress: parsedUrl.hostname,
        route: parsedUrl.pathname,
        durationSeconds: (performance.now() - start) / 1000,
        ...(status !== undefined ? { status } : {}),
        ...(errorType ? { errorType } : {}),
      });
    }
  }

  async sendOtp(message: EmailMessage): Promise<void> {
    return this.post("otp", message);
  }
  async sendRecoveryNotice(message: EmailMessage): Promise<void> {
    return this.post("recovery_notice", message);
  }
}

/** Factory for the configured email delivery provider. */
export function createEmailProvider(env: Env): EmailProvider {
  switch (env.EMAIL_PROVIDER) {
    case "console":
      return new ConsoleEmailProvider(env.EMAIL_FROM);
    case "webhook":
      if (!env.EMAIL_WEBHOOK_URL) {
        throw new Error("EMAIL_WEBHOOK_URL is required for EMAIL_PROVIDER=webhook");
      }
      return new WebhookEmailProvider(env.EMAIL_WEBHOOK_URL, env.EMAIL_FROM);
    case "disabled":
      return new DisabledEmailProvider();
  }
}

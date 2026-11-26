export interface NormalizedOrigin {
  origin: string;
  host: string;
  protocol: string;
  localDev: boolean;
}

/** Normalize a URL to its canonical scheme/host/port origin tuple. */
export function normalizeOrigin(raw: string): NormalizedOrigin {
  const u = new URL(raw);
  const host = u.hostname.toLowerCase();
  const localDev =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.endsWith(".localhost");
  return {
    origin: u.origin,
    host,
    protocol: u.protocol,
    localDev,
  };
}


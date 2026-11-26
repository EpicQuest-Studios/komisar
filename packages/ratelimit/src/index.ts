export interface RateLimiter {
  /** Returns remaining tokens; returns -1 when the bucket is empty. */
  check(key: string, limit: number, windowSeconds: number): Promise<number>;
}

type RateLimitSqlValue = null | number | bigint | string | Uint8Array;

export interface PostgresRateLimitDb {
  readonly dialect?: string;
  get<T>(sql: string, ...params: RateLimitSqlValue[]): Promise<T | undefined>;
}

/**
 * Bounded in-memory fixed-window rate limiter. It is intentionally dependency-free
 * and safe for a single API process: expired keys are swept and total key
 * cardinality is capped to prevent memory exhaustion.
 */
export function createMemoryRateLimiter(
  opts: { maxEntries?: number } = {},
): RateLimiter {
  const maxEntries = opts.maxEntries ?? 10_000;
  const ipBuckets = new Map<string, { count: number; resetAt: number }>();
  const acctBuckets = new Map<string, { count: number; resetAt: number }>();
  let ops = 0;

  const sweep = (
    buckets: Map<string, { count: number; resetAt: number }>,
    now: number,
  ) => {
    for (const [k, v] of buckets) {
      if (v.resetAt <= now) buckets.delete(k);
    }
    while (buckets.size >= maxEntries) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
  };

  return {
    async check(key, limit, windowSeconds) {
      const now = Date.now();
      const buckets = key.startsWith("acct:") ? acctBuckets : ipBuckets;
      if (++ops % 256 === 0 || buckets.size >= maxEntries) sweep(buckets, now);
      const bucket = buckets.get(key);
      if (!bucket || bucket.resetAt <= now) {
        buckets.set(key, { count: 1, resetAt: now + windowSeconds * 1000 });
        return limit - 1;
      }
      if (bucket.count >= limit) return -1;
      bucket.count += 1;
      return limit - bucket.count;
    },
  };
}

/**
 * PostgreSQL fixed-window limiter backed by the UNLOGGED ratelimit_counters
 * table. The upsert is atomic, so replicas share one counter row per bucket.
 * Transient database failures degrade to this pod's bounded in-memory bucket
 * rather than taking authentication offline.
 */
export function createPostgresRateLimiter(
  db: PostgresRateLimitDb,
  opts: { fallbackMaxEntries?: number } = {},
): RateLimiter {
  if (db.dialect && db.dialect !== "postgres") {
    throw new Error("createPostgresRateLimiter requires a postgres database handle");
  }
  const fallback = createMemoryRateLimiter(
    opts.fallbackMaxEntries === undefined ? {} : { maxEntries: opts.fallbackMaxEntries },
  );

  return {
    async check(key, limit, windowSeconds) {
      const now = Date.now();
      const expiresAt = now + windowSeconds * 1000;
      try {
        const row = await db.get<{ count: number; expires_at: number }>(
          `INSERT INTO ratelimit_counters (bucket, count, expires_at, updated_at)
           VALUES (?, 1, ?, ?)
           ON CONFLICT (bucket) DO UPDATE SET
             count = CASE
               WHEN ratelimit_counters.expires_at <= ? THEN 1
               ELSE ratelimit_counters.count + 1
             END,
             expires_at = CASE
               WHEN ratelimit_counters.expires_at <= ? THEN ?
               ELSE ratelimit_counters.expires_at
             END,
             updated_at = ?
           RETURNING count, expires_at`,
          key,
          expiresAt,
          now,
          now,
          now,
          expiresAt,
          now,
        );
        if (!row) throw new Error("rate limit upsert returned no row");
        const count = Number(row.count);
        if (count > limit) return -1;
        return Math.max(0, limit - count);
      } catch {
        return fallback.check(key, limit, windowSeconds);
      }
    },
  };
}

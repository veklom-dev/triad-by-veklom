export interface RateLimitDecision {
  allowed: boolean;
  retryAfterSec: number;
  remaining: number;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, RateBucket>();
  public readonly maxBuckets: number;
  private opsSincePurge = 0;
  private readonly purgeEveryOps: number;

  constructor(maxBuckets = 10_000, purgeEveryOps = 128) {
    if (!Number.isInteger(maxBuckets) || maxBuckets < 1) {
      throw new Error(`SlidingWindowRateLimiter maxBuckets must be >= 1 (got ${maxBuckets}).`);
    }
    this.maxBuckets = maxBuckets;
    this.purgeEveryOps = Math.max(1, purgeEveryOps);
  }

  get size(): number {
    return this.buckets.size;
  }

  clear(): void {
    this.buckets.clear();
    this.opsSincePurge = 0;
  }

  private purgeExpired(now: number, maxScan?: number): void {
    let scanned = 0;
    for (const [key, bucket] of this.buckets.entries()) {
      if (now >= bucket.resetAt) {
        this.buckets.delete(key);
      }
      scanned++;
      if (maxScan !== undefined && scanned >= maxScan) {
        break;
      }
    }
  }

  private ensureCapacityForInsert(now: number): void {
    if (this.buckets.size < this.maxBuckets) return;
    // First reclaim all expired buckets before evicting live ones
    this.purgeExpired(now);
    // Deterministic LRU/oldest eviction preserving size <= maxBuckets
    while (this.buckets.size >= this.maxBuckets) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey === undefined) break;
      this.buckets.delete(oldestKey);
    }
  }

  check(
    bucketKey: string,
    maxRequests: number,
    windowMs: number,
    now = Date.now()
  ): RateLimitDecision {
    const safeMax = Math.max(1, Math.floor(maxRequests));
    const safeWindow = Math.max(1, Math.floor(windowMs));

    this.opsSincePurge++;
    if (this.opsSincePurge >= this.purgeEveryOps) {
      this.opsSincePurge = 0;
      this.purgeExpired(now, 256);
    }

    const existing = this.buckets.get(bucketKey);
    if (existing && now < existing.resetAt) {
      // Refresh LRU position
      this.buckets.delete(bucketKey);
      this.buckets.set(bucketKey, existing);

      if (existing.count >= safeMax) {
        return {
          allowed: false,
          retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
          remaining: 0,
        };
      }
      existing.count += 1;
      return {
        allowed: true,
        retryAfterSec: 0,
        remaining: Math.max(0, safeMax - existing.count),
      };
    }

    if (existing) {
      this.buckets.delete(bucketKey);
    }

    this.ensureCapacityForInsert(now);
    this.buckets.set(bucketKey, { count: 1, resetAt: now + safeWindow });

    return {
      allowed: true,
      retryAfterSec: 0,
      remaining: Math.max(0, safeMax - 1),
    };
  }
}

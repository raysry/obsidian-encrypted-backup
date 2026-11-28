import { clearTimeout as nodeClearTimeout, setTimeout as nodeSetTimeout } from "node:timers";

export class AbortError extends Error {
  readonly reason: string;

  constructor(reason = "aborted") {
    super(reason);
    this.name = "AbortError";
    this.reason = reason;
  }
}

export function cancellableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    if (signal?.aborted) {
      return Promise.reject(new AbortError(String(signal.reason ?? "aborted")));
    }
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(new AbortError(String(signal.reason ?? "aborted")));
      return;
    }
    const onAbort = () => {
      nodeClearTimeout(timer);
      reject(new AbortError(String(signal?.reason ?? "aborted")));
    };
    const timer = nodeSetTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * GCRA / leaky-bucket bandwidth pacer.
 * Overlaps socket write latency with token replenishment while bounding sustained
 * throughput at <= bytesPerSec and preventing bursts after idle stalls.
 * bytesPerSec <= 0 or non-finite disables rate limiting.
 */
export class RateLimiter {
  readonly bytesPerSec: number;
  private nextSlotMs: number | null = null;

  constructor(bytesPerSec: number) {
    this.bytesPerSec = Number.isFinite(bytesPerSec) && bytesPerSec > 0 ? bytesPerSec : 0;
  }

  /**
   * Recommended write slice size (~10 slices/sec when rate-limited, capped at 64 KiB
   * so high rate limits avoid Windows/macOS timer-granularity collapse).
   */
  getRecommendedSliceSize(): number {
    if (this.bytesPerSec <= 0) {
      return 64 * 1024;
    }
    return Math.max(1024, Math.min(64 * 1024, Math.floor(this.bytesPerSec / 10)));
  }

  /**
   * Expected pacing interval for a single recommended slice in milliseconds.
   */
  getSliceIntervalMs(): number {
    if (this.bytesPerSec <= 0) {
      return 0;
    }
    return Math.ceil((this.getRecommendedSliceSize() / this.bytesPerSec) * 1000);
  }

  /**
   * Reserves bandwidth budget for `bytes` and sleeps until its scheduled send slot.
   */
  async consume(bytes: number, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) {
      throw new AbortError(String(signal.reason ?? "aborted"));
    }
    if (this.bytesPerSec <= 0 || bytes <= 0) {
      return;
    }

    const now = performance.now();
    const durationMs = (bytes / this.bytesPerSec) * 1000;
    const sendAt = this.nextSlotMs === null ? now : Math.max(this.nextSlotMs, now);
    this.nextSlotMs = sendAt + durationMs;

    const waitMs = sendAt - now;
    if (waitMs > 0) {
      await cancellableSleep(waitMs, signal);
    }
  }
}

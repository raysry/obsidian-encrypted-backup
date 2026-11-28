import assert from "node:assert/strict";
import test from "node:test";
import { AbortError, RateLimiter } from "../src/ratelimiter.ts";

test("RateLimiter GCRA paces transmission accurately without halving under write latency", async () => {
  // 100 KB/s transmitting 6 * 8 KB = 48 KB:
  // First slice goes immediately at t=0, last slice at t=400ms (overlaps simulated 40ms socket write!)
  const limiter = new RateLimiter(100 * 1024);
  const start = performance.now();
  const sliceSize = 8 * 1024;
  for (let i = 0; i < 6; i++) {
    await limiter.consume(sliceSize);
    // Simulate 35ms network write latency (less than 80ms pacing interval)
    await new Promise((r) => setTimeout(r, 35));
  }
  const elapsed = performance.now() - start;
  // Expected ~435ms (5 * 80ms + 35ms last write), NOT 5*(80+35)=610ms!
  assert.ok(elapsed >= 380, `Expected >= 380ms, got ${elapsed.toFixed(1)}ms`);
  assert.ok(elapsed < 560, `Expected write latency to overlap pacing (< 560ms), got ${elapsed.toFixed(1)}ms`);
});

test("RateLimiter handles 0, negative, and NaN safely as unlimited", async () => {
  for (const val of [0, -50, Number.NaN, Number.POSITIVE_INFINITY]) {
    const limiter = new RateLimiter(val);
    assert.equal(limiter.bytesPerSec, 0);
    assert.equal(limiter.getRecommendedSliceSize(), 64 * 1024);
    const start = performance.now();
    await limiter.consume(1024 * 1024);
    assert.ok(performance.now() - start < 50);
  }
});

test("RateLimiter aborts immediately on AbortSignal", async () => {
  const limiter = new RateLimiter(1024); // 1 KB/s
  await limiter.consume(1024); // Prime next slot +1000ms

  const ac = new AbortController();
  setTimeout(() => ac.abort("paused"), 60);

  const start = performance.now();
  await assert.rejects(
    () => limiter.consume(1024, ac.signal),
    (err: unknown) => err instanceof AbortError && err.reason === "paused"
  );
  const elapsed = performance.now() - start;
  assert.ok(elapsed < 300, `Expected fast abort, got ${elapsed.toFixed(1)}ms`);
});

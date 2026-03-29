import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { RateLimiter } from '../../src/core/rate-limiter.js';

describe('RateLimiter', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('tryAcquire() succeeds when tokens available', () => {
    const limiter = new RateLimiter(60); // 60 RPM

    expect(limiter.tryAcquire()).toBe(true);
    expect(limiter.tryAcquire()).toBe(true);
  });

  it('tryAcquire() fails when tokens exhausted', () => {
    const limiter = new RateLimiter(2); // only 2 tokens

    expect(limiter.tryAcquire()).toBe(true);
    expect(limiter.tryAcquire()).toBe(true);
    expect(limiter.tryAcquire()).toBe(false);
  });

  it('tokens refill over time', () => {
    const limiter = new RateLimiter(60); // 1 token per second

    // Exhaust all tokens
    for (let i = 0; i < 60; i++) {
      limiter.tryAcquire();
    }
    expect(limiter.tryAcquire()).toBe(false);

    // Advance 2 seconds => ~2 tokens refilled
    vi.advanceTimersByTime(2000);

    expect(limiter.tryAcquire()).toBe(true);
    expect(limiter.tryAcquire()).toBe(true);
  });

  it('acquire() waits when no tokens available', async () => {
    const limiter = new RateLimiter(60); // 1 token per second

    // Exhaust all tokens
    for (let i = 0; i < 60; i++) {
      limiter.tryAcquire();
    }

    // acquire() should set a timer and resolve after refill
    const acquirePromise = limiter.acquire();

    // Advance time so the token refills
    vi.advanceTimersByTime(2000);

    // Should resolve without error
    await expect(acquirePromise).resolves.toBeUndefined();
  });
});

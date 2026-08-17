import { describe, expect, it } from 'vitest';

import { RequestBudgetExceededError } from '../../src/utils/errors.js';
import { RateLimiter } from '../../src/scanner/rate-limit.js';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('RateLimiter', () => {
  it('allows requests up to the budget', async () => {
    const limiter = new RateLimiter(0, 3);
    await limiter.acquire();
    await limiter.acquire();
    await limiter.acquire();
    expect(limiter.requests).toBe(3);
  });

  it('throws when the budget is exceeded', async () => {
    const limiter = new RateLimiter(0, 2);
    await limiter.acquire();
    await limiter.acquire();
    await expect(limiter.acquire()).rejects.toThrow(RequestBudgetExceededError);
  });

  it('rejects budget of zero requests', async () => {
    const limiter = new RateLimiter(0, 0);
    await expect(limiter.acquire()).rejects.toThrow(RequestBudgetExceededError);
  });

  it('enforces the minimum interval', async () => {
    const limiter = new RateLimiter(100, 100);
    const started = Date.now();
    await limiter.acquire();
    await limiter.acquire();
    const elapsed = Date.now() - started;
    expect(elapsed).toBeGreaterThanOrEqual(90);
  });

  it('does not wait when the interval already elapsed', async () => {
    const limiter = new RateLimiter(50, 100);
    const started = Date.now();
    await limiter.acquire();
    await sleep(60);
    await limiter.acquire();
    const elapsed = Date.now() - started;
    expect(elapsed).toBeLessThan(90);
  });

  it('tracks the request count', async () => {
    const limiter = new RateLimiter(0, 5);
    expect(limiter.requests).toBe(0);
    await limiter.acquire();
    expect(limiter.requests).toBe(1);
  });

  it('allows no wait with zero interval', async () => {
    const limiter = new RateLimiter(0, 100);
    const started = Date.now();
    await limiter.acquire();
    await limiter.acquire();
    expect(Date.now() - started).toBeLessThan(50);
  });
});

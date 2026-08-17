import { RequestBudgetExceededError } from '../utils/errors.js';

export class RateLimiter {
  private lastRequestAt = 0;
  private requestCount = 0;

  constructor(
    private readonly minIntervalMs: number,
    private readonly maxRequests: number,
  ) {}

  get requests(): number {
    return this.requestCount;
  }

  async acquire(): Promise<void> {
    if (this.requestCount >= this.maxRequests) {
      throw new RequestBudgetExceededError();
    }
    const elapsed = Date.now() - this.lastRequestAt;
    const wait = this.minIntervalMs - elapsed;
    if (wait > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, wait));
    }
    this.lastRequestAt = Date.now();
    this.requestCount++;
  }
}

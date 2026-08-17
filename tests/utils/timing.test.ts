import { describe, expect, it } from 'vitest';

import { formatDuration } from '../../src/utils/timing.js';

describe('formatDuration', () => {
  it('formats milliseconds', () => {
    expect(formatDuration(250)).toBe('250ms');
  });

  it('formats sub-second values', () => {
    expect(formatDuration(42)).toBe('42ms');
  });

  it('formats seconds with two decimals', () => {
    expect(formatDuration(1420)).toBe('1.42s');
  });

  it('formats multi-second values', () => {
    expect(formatDuration(9500)).toBe('9.50s');
  });
});

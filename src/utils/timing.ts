export function nowMs(): number {
  return performance.now();
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatDurationRounded(ms: number): string {
  return formatDuration(ms);
}

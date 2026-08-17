import type { CheckContext } from '../../src/checks/context.js';
import { HttpClient } from '../../src/scanner/request.js';
import type { ScanMode } from '../../src/types/scanner.js';
import { scanOptions } from './scan.js';
import { startRoutesServer, type MockServer, type Route } from './server.js';

export interface ContextFixture {
  ctx: CheckContext;
  server: MockServer;
}

export async function contextFor(
  url: string,
  mode: ScanMode,
  routes: Record<string, Route>,
): Promise<ContextFixture> {
  const server = await startRoutesServer(routes);
  const http = new HttpClient({
    timeoutMs: 5000,
    maxRedirects: 5,
    minRequestIntervalMs: 0,
    maxRequests: 100,
    userAgent: 'websec-test/1.0',
    mode,
  });
  const target = new URL(`${server.url}${url}`);
  const initial = await http.fetch(target);
  const ctx: CheckContext = {
    target,
    mode,
    options: scanOptions({ mode }),
    config: { authorizedTargets: [] },
    http,
    initial,
    httpsProbe: null,
    isLocal: true,
  };
  return { ctx, server };
}

import http from 'node:http';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';

export interface MockRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
}

export interface MockServer {
  url: string;
  port: number;
  requests: MockRequest[];
  close(): Promise<void>;
}

export type Handler = (req: IncomingMessage, res: ServerResponse) => void;

function recordRequests(requests: MockRequest[], handler: Handler): Handler {
  return (req, res) => {
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(req.headers)) {
      headers[key] = value ?? '';
    }
    requests.push({ method: req.method ?? 'GET', url: req.url ?? '/', headers });
    handler(req, res);
  };
}

export function startServer(handler: Handler): Promise<MockServer> {
  return new Promise((resolve, reject) => {
    const requests: MockRequest[] = [];
    const server = http.createServer(recordRequests(requests, handler));
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('Failed to obtain server address'));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${address.port}`,
        port: address.port,
        requests,
        close: () => new Promise<void>((resolveClose) => server.close(() => resolveClose())),
      });
    });
  });
}

export function startHttpsServer(key: string, cert: string, handler: Handler): Promise<MockServer> {
  return new Promise((resolve, reject) => {
    const requests: MockRequest[] = [];
    const server = https.createServer({ key, cert }, recordRequests(requests, handler));
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      if (address === null || typeof address === 'string') {
        reject(new Error('Failed to obtain server address'));
        return;
      }
      resolve({
        url: `https://127.0.0.1:${address.port}`,
        port: address.port,
        requests,
        close: () => new Promise<void>((resolveClose) => server.close(() => resolveClose())),
      });
    });
  });
}

export interface RouteResponse {
  status?: number;
  headers?: Record<string, string | string[]>;
  body?: string;
}

export type Route = RouteResponse | ((req: IncomingMessage) => RouteResponse);

export function startRoutesServer(routes: Record<string, Route>): Promise<MockServer> {
  return startServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const route = routes[url.pathname] ?? routes['*'] ?? { status: 404, body: 'not found' };
    const response = typeof route === 'function' ? route(req) : route;
    const headers: Record<string, string | string[]> = {
      'Content-Type': 'text/html; charset=utf-8',
      ...(response.headers ?? {}),
    };
    res.writeHead(response.status ?? 200, headers);
    res.end(response.body ?? '');
  });
}

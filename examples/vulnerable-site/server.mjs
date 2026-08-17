// Deliberately vulnerable lab application for local testing only.
// All data is fictional. No real credentials, tokens or personal data.
// Only scan this application locally. Never deploy it.

import http from 'node:http';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = 'localhost';

const SECURE_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cache-Control': 'no-store',
};

function insecureHeaders() {
  return {
    Server: 'nginx/1.24.0',
    'X-Powered-By': 'Express/4.18.2',
    'X-AspNet-Version': '4.0.30319',
  };
}

const VERBOSE_404 = `<!doctype html>
<html><head><title>404 Not Found</title></head><body>
<h1>Application Error</h1>
<pre>Error: Cannot find module for route
    at handleRequest (C:\\apps\\websec-lab\\server.mjs:142:17)
    at Router.handle (/app/node_modules/express/lib/router/index.js:397:5)
    at processTicksAndRejections (node:internal/process/task_queues:96:5)
SQLSTATE[42S02]: Base table or view not found: 1146 Table 'websec_db.pages' doesn't exist
</pre>
</body></html>`;

const CLEAN_404 =
  '<!doctype html><html><head><title>404</title></head><body><h1>Not Found</h1></body></html>';

const INDEX_HTML = `<!doctype html>
<html><head><title>Websec Lab</title></head><body>
<h1>Websec Lab</h1>
<p>Deliberately vulnerable application for local testing.</p>
<ul>
  <li><a href="/secure">/secure</a></li>
  <li><a href="/insecure">/insecure</a></li>
  <li><a href="/headers">/headers</a></li>
  <li><a href="/cookies">/cookies</a></li>
  <li><a href="/cors">/cors</a></li>
  <li><a href="/error">/error</a></li>
  <li><a href="/info">/info</a></li>
  <li><a href="/forms">/forms</a></li>
</ul>
<form action="/login" method="post">
  <input type="text" name="username" />
  <input type="password" name="password" />
  <button type="submit">Login</button>
</form>
</body></html>`;

const SECURE_HTML = `<!doctype html>
<html><head><title>Secure</title></head><body>
<h1>Secure page</h1>
<form action="/secure/account" method="post">
  <input type="hidden" name="csrf_token" value="fictional-token" />
  <input type="text" name="name" />
  <button type="submit">Save</button>
</form>
</body></html>`;

const INSECURE_HTML = `<!doctype html>
<html><head><title>Insecure</title></head><body>
<h1>Insecure page</h1>
<form action="http://example.test/login" method="post">
  <input type="text" name="username" />
  <input type="password" name="password" />
  <button type="submit">Login</button>
</form>
</body></html>`;

const FORMS_HTML = `<!doctype html>
<html><head><title>Forms</title></head><body>
<h1>Forms</h1>
<form action="/forms/protected" method="post">
  <input type="hidden" name="authenticity_token" value="fictional-token" />
  <input type="text" name="comment" />
  <button type="submit">Submit protected</button>
</form>
<form action="http://example.test/submit" method="post">
  <input type="text" name="comment" />
  <button type="submit">Submit unprotected</button>
</form>
</body></html>`;

function send(res, status, headers, body) {
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers });
  res.end(body);
}

function isInsecurePath(pathname) {
  return pathname.startsWith('/insecure') || pathname.startsWith('/cors');
}

function isSecurePath(pathname) {
  return pathname.startsWith('/secure');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${HOST}:${PORT}`);
  const pathname = url.pathname;

  // OPTIONS handling
  if (req.method === 'OPTIONS') {
    if (isInsecurePath(pathname)) {
      res.writeHead(204, {
        Allow: 'GET, HEAD, OPTIONS, TRACE, PUT',
        'Access-Control-Allow-Origin': req.headers.origin ?? '*',
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS, TRACE, PUT',
        'Access-Control-Allow-Headers': 'Content-Type, X-Websec-Probe',
      });
    } else {
      res.writeHead(204, { Allow: 'GET, HEAD, OPTIONS' });
    }
    res.end();
    return;
  }

  // TRACE handling (fictional)
  if (req.method === 'TRACE') {
    if (isInsecurePath(pathname)) {
      const body = `TRACE ${pathname} HTTP/1.1\r\n${req.headers['x-websec-probe'] ? 'X-Websec-Probe: 1\r\n' : ''}`;
      res.writeHead(200, { 'Content-Type': 'message/http' });
      res.end(body);
    } else {
      res.writeHead(405, { Allow: 'GET, HEAD, OPTIONS' });
      res.end();
    }
    return;
  }

  // PUT handling (fictional)
  if (req.method === 'PUT') {
    if (isInsecurePath(pathname)) {
      res.writeHead(201, { 'Content-Type': 'text/plain' });
      res.end('Created (fictional)');
    } else {
      res.writeHead(405, { Allow: 'GET, HEAD, OPTIONS' });
      res.end();
    }
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { Allow: 'GET, HEAD, OPTIONS' });
    res.end();
    return;
  }

  switch (pathname) {
    case '/':
      send(res, 200, {}, INDEX_HTML);
      break;
    case '/secure':
      send(res, 200, SECURE_HEADERS, SECURE_HTML);
      break;
    case '/insecure':
      res.setHeader('Set-Cookie', [
        'session=abc123; Path=/',
        'remember=1; Max-Age=2592000; Path=/',
      ]);
      if (req.headers.origin) {
        res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
        res.setHeader('Access-Control-Allow-Credentials', 'true');
        res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS, TRACE, PUT');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Websec-Probe');
      } else {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Credentials', 'true');
      }
      send(res, 200, insecureHeaders(), INSECURE_HTML);
      break;
    case '/headers':
      send(res, 200, insecureHeaders(), '<h1>Insecure headers</h1>');
      break;
    case '/cookies':
      res.setHeader('Set-Cookie', [
        'session=abc123; Path=/',
        'auth=tok1234; HttpOnly; Path=/',
        'pref=dark; SameSite=None; Path=/',
        'token=xyz789; Domain=.example.test; Max-Age=86400; Path=/',
      ]);
      send(res, 200, insecureHeaders(), '<h1>Insecure cookies</h1>');
      break;
    case '/cors':
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', '*');
      res.setHeader('Access-Control-Allow-Headers', '*');
      send(res, 200, insecureHeaders(), '<h1>Insecure CORS</h1>');
      break;
    case '/error':
      res.writeHead(500, insecureHeaders());
      res.end(`<!doctype html><html><head><title>500</title></head><body>
<h1>Internal Server Error</h1>
<pre>TypeError: Cannot read properties of undefined (reading 'id')
    at findUser (C:\\apps\\websec-lab\\server.mjs:88:23)
    at processRequest (/app/src/routes/users.js:34:9)
SQLSTATE[HY000]: General error: 2006 MySQL server has gone away
</pre>
</body></html>`);
      break;
    case '/info':
      send(
        res,
        200,
        {
          Server: 'nginx/1.24.0',
          'X-Powered-By': 'Express/4.18.2',
          'X-Generator': 'WordPress 6.4.2',
          Via: '1.1 websec-lab-proxy',
        },
        '<h1>Server info</h1><p>fictional deployment details</p>',
      );
      break;
    case '/forms':
      send(res, 200, insecureHeaders(), FORMS_HTML);
      break;
    case '/debug':
      send(
        res,
        200,
        insecureHeaders(),
        `<h1>Debug</h1><pre>NODE_ENV=development
DB_CONNECTION=fictional
DEBUG=true
</pre>`,
      );
      break;
    case '/uploads':
      send(
        res,
        200,
        insecureHeaders(),
        `<html><head><title>Index of /uploads</title></head><body>
<h1>Index of /uploads</h1><pre>
<a href="../">../</a>
<a href="report-2026.pdf">report-2026.pdf</a>
<a href="backup.zip">backup.zip</a>
</pre></body></html>`,
      );
      break;
    default:
      if (
        isInsecurePath(pathname) ||
        pathname.startsWith('/error') ||
        pathname.startsWith('/debug')
      ) {
        send(res, 404, insecureHeaders(), VERBOSE_404);
      } else if (isSecurePath(pathname)) {
        send(res, 404, SECURE_HEADERS, CLEAN_404);
      } else {
        send(res, 404, {}, CLEAN_404);
      }
      break;
  }
});

server.listen(PORT, () => {
  console.log(`Websec lab server listening on http://${HOST}:${PORT}`);
  console.log('Scan with: websec scan http://localhost:3000 --mode lab');
});

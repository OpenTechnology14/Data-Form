/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import type { TLSSocket } from 'node:tls';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { DataFormService, AccessDenied } from './service.js';
import { AuthenticationRequired } from './security/accounts.js';
import { StoreConflict } from './storage/contracts.js';
import { createDataFormMcpServer, type HostCommands } from './mcp-server.js';
import { equalSecret, sha256 } from './security/policy.js';
import type { ReportingOutbox } from './reporting-outbox.js';
import { dashboardHtml, formHtml, page, css, browserJs, escapeHtml } from './web.js';
interface Session { credential: string; csrf: string; expiresAt: number }
class HttpError extends Error { constructor(readonly status: number, message: string) { super(message); } }
const submission = z.object({ requestId: z.string().uuid(), values: z.unknown() }).strict();
export function createDataFormHandler(service: DataFormService, options: { outbox?: ReportingOutbox; hosts?: (credential: string) => Promise<HostCommands | undefined>; localLaunch?: { codeHash: string; credential: string; expiresAt: number } } = {}) {
  const sessions = new Map<string, Session>();
  const limits = new Map<string, { started: number; count: number }>();
  let active = 0; let launchConsumed = false;
  function rate(key: string, maximum: number) {
    const now = Date.now();
    for (const [k, v] of limits) if (now - v.started > 60_000) limits.delete(k);
    const bucket = limits.get(key) ?? { started: now, count: 0 };
    if (limits.size >= 5000 && !limits.has(key)) throw new HttpError(429, 'Request capacity reached.');
    if (++bucket.count > maximum) throw new HttpError(429, 'Too many requests; retry later.');
    limits.set(key, bucket);
  }
  async function body(req: IncomingMessage, maximum = 65536): Promise<string> {
    const advertised = req.headers['content-length'];
    if (advertised && (!/^\d+$/.test(advertised) || Number(advertised) > maximum)) throw new HttpError(413, 'Request too large.');
    const chunks: Buffer[] = []; let size = 0;
    for await (const raw of req) { const part = Buffer.isBuffer(raw) ? raw : Buffer.from(raw); size += part.length;
      if (size > maximum) throw new HttpError(413, 'Request too large.'); chunks.push(part); }
    return Buffer.concat(chunks).toString('utf8');
  }
  async function json(req: IncomingMessage, maximum?: number): Promise<unknown> {
    if (req.headers['content-type']?.split(';')[0] !== 'application/json') throw new HttpError(415, 'Expected application/json.');
    try { return JSON.parse(await body(req, maximum)) as unknown; }
    catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(400, 'Invalid JSON.'); }
  }
  const send = (res: ServerResponse, status: number, value: unknown, type = 'application/json') => {
    if (res.headersSent) return;
    res.writeHead(status, { 'Content-Type': `${type}; charset=utf-8` });
    res.end(type === 'application/json' ? JSON.stringify(value) : String(value));
  };
  function session(req: IncomingMessage): Session | undefined {
    const cookie = req.headers.cookie?.split(';').map(x => x.trim()).find(x => x.startsWith('df_session='))?.slice(11);
    if (!cookie || !/^[A-Za-z0-9_-]{43}$/.test(cookie)) return;
    const value = sessions.get(cookie);
    if (value && value.expiresAt > Date.now()) return value;
    sessions.delete(cookie);
  }
  async function credential(req: IncomingMessage, mutation = false) {
    const auth = req.headers.authorization;
    if (auth) {
      if (!/^Bearer [A-Za-z0-9_-]{43}$/.test(auth)) throw new HttpError(401, 'Authentication required.');
      const token = auth.slice(7); await service.identity(token); return token;
    }
    const current = session(req); if (!current) throw new HttpError(401, 'Authentication required.');
    if (mutation && (typeof req.headers['x-csrf-token'] !== 'string' || !equalSecret(req.headers['x-csrf-token'], current.csrf))) throw new HttpError(403, 'CSRF verification required.');
    await service.identity(current.credential); return current.credential;
  }
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (++active > 32) { active--; send(res, 503, { error: 'Server busy.' }); return; }
    res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");
    try {
      const policy = await service.policy.read(); const origin = new URL(policy.publicOrigin).origin;
      if (req.headers.host !== new URL(origin).host || (req.headers.origin && req.headers.origin !== origin)) throw new HttpError(403, 'Origin or host not permitted.');
      const url = new URL(req.url ?? '/', origin);
      if (url.origin !== origin || url.username || url.password) throw new HttpError(403, 'Invalid request target.');
      if (origin.startsWith('https:')) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
      const path = url.pathname; const ip = req.socket.remoteAddress ?? 'unknown';
      if (origin.startsWith('https:') && (req.socket as TLSSocket).encrypted !== true) throw new HttpError(426, 'HTTPS required.');
      if (origin.startsWith('http:') && !['127.0.0.1','::1','::ffff:127.0.0.1'].includes(ip)) throw new HttpError(403, 'Local HTTP requires loopback access.');
      rate(`all:${ip}`, 300);
      if (path === '/local' && req.method === 'GET') {
        const launch = options.localLaunch; const code = url.searchParams.get('code') ?? '';
        if (!launch || launchConsumed || launch.expiresAt < Date.now() || code.length !== 43
          || !['127.0.0.1', 'localhost', '[::1]'].includes(new URL(origin).hostname)
          || !['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(ip)
          || !equalSecret(launch.codeHash, sha256(code))) throw new HttpError(403, 'Local launch unavailable.');
        // Reserve synchronously before authentication yields; failed redemption stays consumed.
        launchConsumed = true;
        await service.identity(launch.credential);
        if (sessions.size >= 1000) throw new HttpError(503, 'Session capacity reached.');
        const key = randomBytes(32).toString('base64url'), csrf = randomBytes(32).toString('base64url');
        sessions.set(key, { credential: launch.credential, csrf, expiresAt: Date.now() + 8 * 60 * 60_000 });
        res.setHeader('Set-Cookie', `df_session=${key}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${origin.startsWith('https:') ? '; Secure' : ''}`);
        res.writeHead(303, { Location: '/' }); res.end(); return;
      }
      if (path === '/healthz' && req.method === 'GET') { send(res, 200, { status: 'process_ready', securityModule: policy.moduleId, applicationAcceptance: 'not_asserted' }); return; }
      if (path === '/assets/app.js' && req.method === 'GET') { send(res, 200, browserJs, 'text/javascript'); return; }
      if (path === '/assets/style.css' && req.method === 'GET') { send(res, 200, css, 'text/css'); return; }
      if (path === '/' && req.method === 'GET') { send(res, 200, dashboardHtml(), 'text/html'); return; }
      if (path === '/session' && req.method === 'POST') {
        if (req.headers.origin !== origin) throw new HttpError(403, 'Origin required for browser sign-in.');
        rate(`login:${ip}`, 10);
        const input = z.object({ credential: z.string().min(32).max(512) }).strict().parse(await json(req));
        await service.identity(input.credential);
        for (const [key, value] of sessions) if (value.expiresAt < Date.now()) sessions.delete(key);
        if (sessions.size >= 1000) throw new HttpError(503, 'Session capacity reached.');
        const key = randomBytes(32).toString('base64url'); const csrf = randomBytes(32).toString('base64url');
        sessions.set(key, { credential: input.credential, csrf, expiresAt: Date.now() + 8 * 60 * 60_000 });
        res.setHeader('Set-Cookie', `df_session=${key}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${origin.startsWith('https:') ? '; Secure' : ''}`);
        send(res, 200, { csrf }); return;
      }
      if (path === '/session' && req.method === 'GET') { await credential(req); send(res, 200, { csrf: session(req)?.csrf }); return; }
      if (path === '/session' && req.method === 'DELETE') {
        await credential(req, true);
        const cookie = req.headers.cookie?.split(';').map(x => x.trim()).find(x => x.startsWith('df_session='))?.slice(11);
        if (cookie) sessions.delete(cookie);
        res.setHeader('Set-Cookie', `df_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${origin.startsWith('https:') ? '; Secure' : ''}`);
        send(res, 200, { signedOut: true }); return;
      }
      const publicForm = /^\/f\/([a-fA-F0-9-]{36})$/.exec(path);
      if (publicForm && (req.method === 'GET' || req.method === 'POST')) {
        const f = await service.publicForm(publicForm[1]);
        if (req.method === 'GET') { send(res, 200, formHtml(f), 'text/html'); return; }
        rate(`public:${ip}`, policy.maxSubmissionsPerMinute);
        if (req.headers.origin !== origin) throw new HttpError(403, 'Origin required for public form submission.');
        if (req.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') throw new HttpError(415, 'Expected form submission.');
        const params = new URLSearchParams(await body(req, 32768));
        if ([...params.keys()].some(k => params.getAll(k).length !== 1)) throw new HttpError(400, 'Duplicate form fields.');
        const requestId = z.string().uuid().parse(params.get('_requestId')); params.delete('_requestId');
        const input: Record<string, unknown> = Object.fromEntries(params);
        for (const field of f.fields) {
          if (field.type === 'checkbox') input[field.id] = params.get(field.id) === 'on';
          if (field.type === 'number' && params.has(field.id) && params.get(field.id) !== '') input[field.id] = Number(params.get(field.id));
        }
        const result = await service.submit(f.id, input, requestId);
        send(res, 200, page('Submitted', `<h1>Thank you</h1><p>Your response was received.</p><p>Reference: ${escapeHtml(result.submissionId)}</p>`), 'text/html'); return;
      }
      const publicApi = /^\/api\/public\/forms\/([a-fA-F0-9-]{36})(\/submit)?$/.exec(path);
      if (publicApi && req.method === 'GET' && !publicApi[2]) { send(res, 200, await service.publicForm(publicApi[1])); return; }
      if (publicApi?.[2] && req.method === 'POST') {
        rate(`public:${ip}`, policy.maxSubmissionsPerMinute);
        const input = submission.parse(await json(req, 32768));
        send(res, 201, await service.submit(publicApi[1], input.values, input.requestId)); return;
      }
      if (path === '/api/workspace' && req.method === 'GET') { send(res, 200, (await service.state(await credential(req))).data); return; }
      if (path === '/api/preview' && req.method === 'POST') {
        const token = await credential(req, true); send(res, 200, await service.preview(token, await json(req))); return;
      }
      if (path === '/api/apply' && req.method === 'POST') {
        const token = await credential(req, true);
        const input = z.object({ previewId: z.string().uuid(), operationId: z.string().uuid(), confirmationHash: z.string().length(64) }).strict().parse(await json(req));
        send(res, 200, await service.apply(token, input.previewId, input.operationId, input.confirmationHash)); return;
      }
      if (path === '/mcp' && req.method === 'POST') {
        const token = await credential(req, true); const input = await json(req, 300000);
        const server = createDataFormMcpServer(service, async () => token, { outbox: options.outbox, hosts: await options.hosts?.(token) });
        const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
        res.once('close', () => { void server.close().catch(() => undefined); });
        await server.connect(transport); await transport.handleRequest(req, res, input); return;
      }
      send(res, path === '/mcp' ? 405 : 404, { error: path === '/mcp' ? 'Use authenticated POST for this stateless MCP endpoint.' : 'Not found.' });
    } catch (error) {
      if (error instanceof HttpError) send(res, error.status, { error: error.message });
      else if (error instanceof AuthenticationRequired) { res.setHeader('WWW-Authenticate', 'Bearer realm="data-form"'); send(res, 401, { error: 'Authentication required.' }); }
      else if (error instanceof AccessDenied) send(res, 403, { error: 'Access denied.' });
      else if (error instanceof StoreConflict) send(res, 409, { error: 'Workspace changed; refresh and retry.' });
      else send(res, 400, { error: 'Request unavailable: check credentials, permissions, fields and current workspace revision.' });
    } finally { active--; }
  };
}

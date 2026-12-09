/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { createHmac, randomUUID } from 'node:crypto';
import { open, readFile, lstat } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, isAbsolute } from 'node:path';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { z } from 'zod';
import { HostUpdateController, DockerComposeDriver, FileHostJournal, type HostDriver, type UpdateApproval } from './hosting/index.js';
import { loadRuntime, readSecretFile } from './runtime.js';
import { workspace } from './model.js';
import { validateAccounts } from './security/accounts.js';
import { sha256, equalSecret } from './security/policy.js';
import { privateDirectory } from './storage/local.js';
import type { HostCommands } from './mcp-server.js';
const pinned = z.string().regex(/^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$/);
const hostSchema = z.object({ hostId: z.string().regex(/^[a-zA-Z0-9_-]{1,60}$/), composeFile: z.string(), composeSha256: z.string().regex(/^[a-f0-9]{64}$/),
  projectName: z.string(), service: z.string(), allowedBindRoots: z.array(z.string()).max(20).optional(), allowedImages: z.array(pinned).min(1).max(30), runtimeConfigFile: z.string(),
  healthCredentialFile: z.string(), rollbackPairs: z.array(z.object({ previous: pinned, target: pinned }).strict()).max(100) }).strict();
const settingsSchema = z.object({ dockerBinary: z.string(), dockerEndpoint: z.string().optional(), backupDirectory: z.string(), hosts: z.array(hostSchema).min(1).max(30) }).strict();
type Runtime = Awaited<ReturnType<typeof loadRuntime>>;
export function approvalProof(plan: unknown, operationId: string, principalId: string, actions: Array<'update' | 'rollback'>, expiresAt: number, key: string) {
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(key)) throw new Error('Strong approval key required.');
  const payload = Buffer.from(JSON.stringify({ planHash: sha256(JSON.stringify(plan)), operationId, principalId, actions, expiresAt })).toString('base64url');
  return payload + '.' + createHmac('sha256', key).update(payload).digest('base64url');
}
export function verifyApproval(request: UpdateApproval, key: string): boolean {
  try {
    if (!/^[A-Za-z0-9_-]{43,128}$/.test(key)) return false;
    const parts = request.proof.split('.'); if (parts.length !== 2 || request.proof.length > 2048) return false;
    const expected = createHmac('sha256', key).update(parts[0]).digest('base64url');
    if (!equalSecret(expected, parts[1])) return false;
    const value = z.object({ planHash: z.string(), operationId: z.string(), principalId: z.string(), actions: z.array(z.enum(['update', 'rollback'])), expiresAt: z.number() }).strict()
      .parse(JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as unknown);
    return value.planHash === sha256(JSON.stringify(request.plan)) && value.operationId === request.operationId && value.principalId === request.principalId
      && value.actions.includes(request.action) && value.expiresAt > Date.now() && value.expiresAt <= Date.now() + 10 * 60_000;
  } catch { return false; }
}
async function probe(origin: URL, token: string | undefined, path: string, signal: AbortSignal) {
  // Connect only to the configured local host; preserve Host/TLS identity for the app.
  return new Promise<{ status: number; data: unknown }>((resolve, reject) => {
    const request = origin.protocol === 'https:' ? httpsRequest : httpRequest;
    const req = request({ protocol: origin.protocol, hostname: origin.hostname === '[::1]' ? '::1' : '127.0.0.1', port: origin.port || (origin.protocol === 'https:' ? 443 : 80),
      servername: origin.hostname, path, method: 'GET', signal, timeout: 10000,
      headers: { Host: origin.host, ...(token ? { Authorization: `Bearer ${token}` } : {}) } }, res => {
      const chunks: Buffer[] = []; let size = 0;
      res.on('data', chunk => { size += chunk.length; if (size > 9 * 1024 * 1024) { req.destroy(); reject(new Error('Health response limit')); } else chunks.push(chunk); });
      res.on('end', () => { try { resolve({ status: res.statusCode ?? 0, data: JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown }); } catch { reject(new Error('Health response invalid')); } });
      res.on('error', () => reject(new Error('Health response unavailable')));
    });
    req.on('error', () => reject(new Error('Application health unavailable'))); req.on('timeout', () => req.destroy()); req.end();
  });
}
export async function createHostRuntime(runtime: Runtime, token: string): Promise<HostCommands | undefined> {
  const config = runtime.config;
  if (!config.hostConfigFile) return;
  if (!config.hostApprovalKeyFile || !config.hostJournalDirectory) throw new Error('Host approval and durable journal configuration required.');
  const file = runtime.path(config.hostConfigFile); const stat = await lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) || stat.size > 100000) throw new Error('Unsafe host configuration.');
  const text = await readFile(file, 'utf8'); const settings = settingsSchema.parse(JSON.parse(text) as unknown); const settingsHash = sha256(text);
  const key = await readSecretFile(runtime.path(config.hostApprovalKeyFile));
  if (key.length < 43) throw new Error('Strong host-approval key required.');
  if (!isAbsolute(settings.backupDirectory) || settings.hosts.some(h => !isAbsolute(h.runtimeConfigFile) || !isAbsolute(h.healthCredentialFile))) throw new Error('Trusted absolute host paths required.');
  const privatePaths = [runtime.path(config.hostApprovalKeyFile), runtime.path(config.hostJournalDirectory), file, runtime.base, settings.backupDirectory];
  for (const host of settings.hosts) for (const root of host.allowedBindRoots ?? []) {
    if (privatePaths.some(path => path === root || path.startsWith(root.replace(/\/$/, '') + '/'))) throw new Error('Host-agent secrets/journal/config/backups must stay outside app-mounted bind roots.');
  }
  const select = (id: string) => { const target = settings.hosts.find(h => h.hostId === id); if (!target) throw new Error('Unknown host.'); return target; };
  const targetHashes = new Map<string, string>();
  for (const host of settings.hosts) targetHashes.set(host.hostId, sha256(await readSecretFile(host.runtimeConfigFile, 65536)));
  const check = async (hostId: string) => {
    if (sha256(await readFile(file, 'utf8')) !== settingsHash) throw new Error('Host settings changed; restart and replan.');
    const target = select(hostId);
    if (sha256(await readSecretFile(target.runtimeConfigFile, 65536)) !== targetHashes.get(hostId)) throw new Error('Target runtime changed; replan.');
    return target;
  };
  const snapshotPath = async (hostId: string, id: string) => {
    if (!/^[a-f0-9-]{36}$/.test(id)) throw new Error('Invalid snapshot.');
    const root = await privateDirectory(join(settings.backupDirectory, select(hostId).hostId)); return join(root, `${id}.json`);
  };
  const driver = new DockerComposeDriver({ dockerBinary: settings.dockerBinary, dockerEndpoint: settings.dockerEndpoint, hosts: settings.hosts,
    backups: {
      async create(hostId, signal) {
        signal.throwIfAborted(); const target = await check(hostId); const app = await loadRuntime(target.runtimeConfigFile);
        const credential = await readSecretFile(target.healthCredentialFile); const { principal } = await app.service.identity(credential);
        const state = await app.service.state(credential); const accounts = validateAccounts(JSON.parse(await readSecretFile(join(app.path(app.config.accountsDirectory), 'state.json'), 2 * 1024 * 1024)) as unknown);
        const id = randomUUID(); const payload = JSON.stringify({ id, hostId, workspaceRevision: state.revision, workspace: state.data, accounts, policySha256: app.config.securityPolicySha256, createdAt: new Date().toISOString() });
        if (payload.length > 12 * 1024 * 1024 || principal.workspaceId !== state.data.id) throw new Error('Snapshot unavailable.');
        const destination = await snapshotPath(hostId, id);
        const handle = await open(destination, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
        try { await handle.writeFile(payload); await handle.sync(); } finally { await handle.close(); }
        const directory = await open(join(settings.backupDirectory, hostId), constants.O_RDONLY); try { await directory.sync(); } finally { await directory.close(); }
        signal.throwIfAborted(); return id;
      },
      async verify(hostId, id, signal) {
        signal.throwIfAborted(); await check(hostId);
        const data: unknown = JSON.parse(await readSecretFile(await snapshotPath(hostId, id), 12 * 1024 * 1024));
        const snapshot = z.object({ id: z.string(), hostId: z.string(), workspaceRevision: z.string(), workspace, accounts: z.unknown(), policySha256: z.string(), createdAt: z.string() }).strict().parse(data);
        validateAccounts(snapshot.accounts); return snapshot.id === id && snapshot.hostId === hostId;
      },
      async rollbackCompatible(hostId, previous, target) { const host = await check(hostId); return previous === target || host.rollbackPairs.some(pair => pair.previous === previous && pair.target === target); },
    },
    async applicationHealth(hostId, signal) {
      const target = await check(hostId); const app = await loadRuntime(target.runtimeConfigFile); const credential = await readSecretFile(target.healthCredentialFile);
      const origin = new URL(app.actualPolicy.publicOrigin);
      const [authorized, anonymous] = await Promise.all([probe(origin, credential, '/api/workspace', signal), probe(origin, undefined, '/api/workspace', signal)]);
      if (authorized.status !== 200 || anonymous.status === 200) return false;
      const state = workspace.parse(authorized.data); if (state.id !== app.actualPolicy.workspaceId) return false;
      if (app.actualPolicy.publicForms) for (const form of state.forms.filter(f => f.published)) {
        const result = await probe(origin, undefined, `/api/public/forms/${form.id}`, signal);
        if (result.status !== 200 || !result.data || typeof result.data !== 'object' || !('id' in result.data) || result.data.id !== form.id) return false;
      }
      return true;
    },
  });
  const wrapped: HostDriver = {
    async status(id, signal) { await check(id); const result = await driver.status(id, signal); return { ...result, configRevision: sha256(result.configRevision + settingsHash + targetHashes.get(id)) }; },
    async preflight(id, image, signal) { await check(id); return driver.preflight(id, image, signal); },
    async backup(id, signal) { await check(id); return driver.backup(id, signal); },
    async apply(id, image, signal) { await check(id); return driver.apply(id, image, signal); },
    async health(id, signal) { await check(id); return driver.health(id, signal); },
    async rollback(id, image, backup, signal) { await check(id); return driver.rollback(id, image, backup, signal); },
  };
  return new HostUpdateController({ journalRoot: runtime.path(config.hostJournalDirectory), driver: wrapped,
    authorize: async () => { const { principal, policy } = await runtime.service.identity(token);
      return { moduleId: policy.moduleId, revision: `${policy.revision}:${sha256(JSON.stringify(policy))}`, principalId: principal.id,
        allowedActions: principal.role === 'admin' ? ['host:read', 'host:update', 'host:rollback'] : [], targets: policy.hostTargets }; },
    approve: async request => verifyApproval(request, await readSecretFile(runtime.path(config.hostApprovalKeyFile ?? ''))),
  });
}
export async function signHostApproval(runtime: Runtime, token: string, planId: string, operationId: string, actions: Array<'update' | 'rollback'>) {
  if (!runtime.config.hostJournalDirectory || !runtime.config.hostApprovalKeyFile) throw new Error('Host configuration required.');
  z.string().uuid().parse(planId); z.string().uuid().parse(operationId);
  const { principal, policy } = await runtime.service.identity(token); if (principal.role !== 'admin') throw new Error('Denied');
  const plan = await new FileHostJournal(runtime.path(runtime.config.hostJournalDirectory)).read('plans', planId);
  if (!plan || plan.principalId !== principal.id || plan.securityRevision !== `${policy.revision}:${sha256(JSON.stringify(policy))}`) throw new Error('Stale host plan.');
  const expiresAt = Date.now() + 5 * 60_000;
  return { proof: approvalProof(plan, operationId, principal.id, actions, expiresAt, await readSecretFile(runtime.path(runtime.config.hostApprovalKeyFile))), expiresAt };
}

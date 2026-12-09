/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { readFile, lstat, open, rename, unlink } from 'node:fs/promises';
import { constants as fsConstants } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import { Accounts, type Principal } from './security/accounts.js';
import { CentralSecurityPolicy } from './security/policy.js';
import { LocalDocumentStore } from './storage/local.js';
import { GitHubDocumentStore } from './storage/github.js';
import { workspace, type Workspace } from './model.js';
import { DataFormService } from './service.js';
import { ReportingOutbox } from './reporting-outbox.js';
const repo = z.object({ allowPublicRepository: z.boolean().default(false), owner: z.string(), repo: z.string(), path: z.string(), branch: z.string(),
  publicWriter: z.object({ login: z.string(), tokenFile: z.string() }).strict().optional() }).strict();
export const runtimeConfig = z.object({ schemaVersion: z.literal(1), accountsDirectory: z.string(),
  securityPolicyFile: z.string(), securityPolicySha256: z.string().regex(/^[a-f0-9]{64}$/),
  storage: z.discriminatedUnion('kind', [z.object({ kind: z.literal('local'), directory: z.string() }).strict(), repo.extend({ kind: z.literal('github') })]),
  reportingOutbox: z.string().optional(), defaultCredentialFile: z.string().optional(),
  hostConfigFile: z.string().optional(), hostApprovalKeyFile: z.string().optional(), hostJournalDirectory: z.string().optional(),
  server: z.object({ bind: z.string().default('127.0.0.1'), port: z.number().int().min(1).max(65535),
    tlsCertificateFile: z.string().optional(), tlsKeyFile: z.string().optional() }).strict(),
}).strict();
export type RuntimeConfig = z.infer<typeof runtimeConfig>;
export async function readSecretFile(path: string, maximumBytes = 16384): Promise<string> {
  const file = await open(path, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  try { const stat = await file.stat(); if (!stat.isFile() || stat.size > maximumBytes || (stat.mode & 0o077)
    || (typeof process.getuid === 'function' && stat.uid !== process.getuid())) throw new Error('Unsafe credential file.');
    return (await file.readFile('utf8')).trim();
  } finally { await file.close(); }
}
export async function loadRuntime(configFile: string) {
  const stat = await lstat(configFile);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 65536 || (stat.mode & 0o077)) throw new Error('Unsafe runtime configuration.');
  const config = runtimeConfig.parse(JSON.parse(await readFile(configFile, 'utf8')) as unknown);
  const base = dirname(resolve(configFile)); const path = (p: string) => resolve(base, p);
  const policy = new CentralSecurityPolicy(path(config.securityPolicyFile), config.securityPolicySha256);
  const actualPolicy = await policy.read();
  const accounts = await Accounts.create(path(config.accountsDirectory));
  const storage = config.storage;
  let local: LocalDocumentStore<Workspace> | undefined;
  if (storage.kind === 'local') local = await LocalDocumentStore.create(path(storage.directory), value => workspace.parse(value));
  const github = (login: string, tokenFile: string) => {
    if (storage.kind !== 'github') throw new Error('GitHub storage unavailable.');
    return new GitHubDocumentStore({ owner: storage.owner, repo: storage.repo, path: storage.path, branch: storage.branch,
      allowPublicRepository: storage.allowPublicRepository, expectedLogin: login, token: () => readSecretFile(path(tokenFile)), validate: value => workspace.parse(value) });
  };
  const storeFor = async (p: Principal) => {
    if (local) return local;
    if (!p.githubLogin || !p.githubTokenFile) throw new Error('This account needs its own GitHub credential mapping.');
    return github(p.githubLogin, p.githubTokenFile);
  };
  const publicStore = local ? async () => { if (!local) throw new Error('Local state unavailable.'); return local; } : storage.kind === 'github' && storage.publicWriter
    ? async () => { const writer = storage.publicWriter; if (!writer) throw new Error('Public writer unavailable.'); return github(writer.login, writer.tokenFile); } : undefined;
  const service = new DataFormService(accounts, policy, storeFor, publicStore);
  const outbox = config.reportingOutbox ? new ReportingOutbox(path(config.reportingOutbox)) : undefined;
  const defaultCredential = async () => {
    if (!config.defaultCredentialFile) throw new Error('Explicit credential file required.');
    return readSecretFile(path(config.defaultCredentialFile));
  };
  return { config, base, path, service, accounts, policy, actualPolicy, outbox, defaultCredential, storeFor };
}

export async function atomicWritePrivateConfig(file: string, config: RuntimeConfig) {
  const path = resolve(file); const original = await lstat(path);
  if (!original.isFile() || original.isSymbolicLink() || (original.mode & 0o077)) throw new Error('Unsafe config destination.');
  const temporary = path + '.new-' + (await import('node:crypto')).randomUUID();
  const handle = await open(temporary, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
  try { await handle.writeFile(JSON.stringify(runtimeConfig.parse(config), null, 2) + '\n'); await handle.sync(); }
  finally { await handle.close(); }
  try { await rename(temporary, path); const directory = await open(dirname(path), fsConstants.O_RDONLY); try { await directory.sync(); } finally { await directory.close(); } }
  finally { await unlink(temporary).catch(() => undefined); }
}

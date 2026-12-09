#!/usr/bin/env node
/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { randomBytes, randomUUID } from 'node:crypto';
import { createHostRuntime, signHostApproval } from './host-runtime.js';
import { parseArgs } from 'node:util';
import { writeFile, readFile, lstat, realpath } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Accounts } from './security/accounts.js';
import { CentralSecurityPolicy, securityPolicy, sha256 } from './security/policy.js';
import { GitHubDocumentStore } from './storage/github.js';
import { privateDirectory, LocalDocumentStore } from './storage/local.js';
import { emptyWorkspace, workspace } from './model.js';
import { loadRuntime, runtimeConfig, readSecretFile } from './runtime.js';
import { createDataFormMcpServer } from './mcp-server.js';
import { createDataFormHandler } from './http-server.js';
const parsed = parseArgs({ allowPositionals: true, options: {
  help: { type: 'boolean' }, 'local-open': { type: 'boolean' }, 'launch-file': { type: 'string' },
  'policy-output': { type: 'string' }, 'workspace-id': { type: 'string' }, 'public-origin': { type: 'string' }, 'public-forms': { type: 'boolean' },
  owner: { type: 'string' }, repo: { type: 'string' }, branch: { type: 'string' }, 'workspace-file': { type: 'string' },
  'initialize-remote': { type: 'boolean' }, 'copy-workspace': { type: 'boolean' }, 'allow-public-data-repository': { type: 'boolean' },
  'public-writer-login': { type: 'string' }, 'public-writer-token-file': { type: 'string' },
  directory: { type: 'string' }, config: { type: 'string' }, policy: { type: 'string' }, 'policy-sha256': { type: 'string' },
  name: { type: 'string' }, role: { type: 'string' }, 'token-file': { type: 'string' },
  'plan-id': { type: 'string' }, 'operation-id': { type: 'string' }, 'approval-action': { type: 'string' }, 'proof-file': { type: 'string' },
  'github-login': { type: 'string' }, 'github-token-file': { type: 'string' }, id: { type: 'string' },
} });
async function main() {
  const [command] = parsed.positionals; const flags = parsed.values;
  if (flags.help || !command || command === 'help') {
    process.stdout.write('Data Form: policy-create, init, serve, stdio, account-create, account-revoke, github-connect, host-key-init, host-approve. See docs/RUNTIME.md.\n'); return;
  }
  if (command === 'policy-create') {
    if (!flags['policy-output'] || !flags['public-origin']) throw new Error('Supply --policy-output and --public-origin.');
    const contract = JSON.parse(await readFile(new URL('../security/AR-NETSEC-01.json', import.meta.url), 'utf8')) as {moduleId:string;revision:string;requiredControls:string[];defaultMaxSubmissionsPerMinute:number};
    const value = securityPolicy.parse({ moduleId: contract.moduleId, revision: contract.revision, requiredControls: contract.requiredControls,
      workspaceId: flags['workspace-id'] ?? randomUUID(), publicOrigin: flags['public-origin'], publicForms: flags['public-forms'] === true,
      maxSubmissionsPerMinute: contract.defaultMaxSubmissionsPerMinute, hostTargets: [] });
    const text = JSON.stringify(value, null, 2) + '\n'; const output = resolve(flags['policy-output']);
    await writeFile(output, text, {mode:0o600,flag:'wx'});
    process.stdout.write(JSON.stringify({moduleId:value.moduleId,revision:value.revision,workspaceId:value.workspaceId,policySha256:sha256(text),policyFile:output})+'\n'); return;
  }
  if (command === 'init') {
    if (!flags.directory || !flags.policy || !flags['policy-sha256']) throw new Error('init requires --directory, --policy, --policy-sha256. Author the policy in Agent Reporting first.');
    const directory = await privateDirectory(flags.directory);
    const policyFile = resolve(flags.policy); const policy = await new CentralSecurityPolicy(policyFile, flags['policy-sha256']).read();
    try { await lstat(join(directory, 'config.json')); throw new Error('Runtime already initialized.'); }
    catch (e) { if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e; }
    const accounts = await Accounts.create(join(directory, 'accounts'));
    const first = await accounts.add({ name: flags.name ?? 'Workspace owner', workspaceId: policy.workspaceId, role: 'admin' });
    const credentialFile = join(directory, 'owner.credential');
    await writeFile(credentialFile, first.token + '\n', { mode: 0o600, flag: 'wx' });
    const store = await LocalDocumentStore.create(join(directory, 'workspace'), value => workspace.parse(value));
    await store.compareAndSwap(null, emptyWorkspace(policy.workspaceId, flags.name ?? 'Data Form workspace'));
    const origin = new URL(policy.publicOrigin);
    const exportedPolicy = join(directory, 'security-policy.json');
    if (await realpath(policyFile) !== exportedPolicy) await writeFile(exportedPolicy, await readFile(policyFile), { mode: 0o600, flag: 'wx' });
    const config = runtimeConfig.parse({ schemaVersion: 1, accountsDirectory: 'accounts', securityPolicyFile: 'security-policy.json',
      securityPolicySha256: flags['policy-sha256'], storage: { kind: 'local', directory: 'workspace' },
      reportingOutbox: 'reporting-outbox', defaultCredentialFile: 'owner.credential',
      server: { bind: '127.0.0.1', port: Number(origin.port || (origin.protocol === 'https:' ? 443 : 80)) } });
    await writeFile(join(directory, 'config.json'), JSON.stringify(config, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    process.stdout.write(JSON.stringify({ initialized: true, workspaceId: policy.workspaceId, accountId: first.id,
      configuration: join(directory, 'config.json'), credentialFile, next: 'serve or stdio with --config; read your credential locally for dashboard sign-in.' }) + '\n'); return;
  }
  if (!flags.config) throw new Error('Use init, serve, stdio, account-create or account-revoke. --config is required after init.');
  const runtime = await loadRuntime(resolve(flags.config));
  if (command === 'account-create') {
    const role = flags.role ?? 'viewer'; if (!['admin', 'editor', 'viewer'].includes(role)) throw new Error('Invalid account role.');
    if (!flags.name || !flags['token-file']) throw new Error('account-create requires --name and a new --token-file.');
    if (!!flags['github-login'] !== !!flags['github-token-file']) throw new Error('Supply both GitHub login and credential-file mapping.');
    const created = await runtime.accounts.add({ name: flags.name, workspaceId: runtime.actualPolicy.workspaceId, role: role as 'admin' | 'editor' | 'viewer',
      githubLogin: flags['github-login'], githubTokenFile: flags['github-token-file'] ? resolve(flags['github-token-file']) : undefined });
    try { await writeFile(resolve(flags['token-file']), created.token + '\n', { mode: 0o600, flag: 'wx' }); }
    catch { await runtime.accounts.revoke(created.id); throw new Error('Credential file could not be created; new account revoked.'); }
    process.stdout.write(JSON.stringify({ accountId: created.id, credentialFile: resolve(flags['token-file']) }) + '\n'); return;
  }
  if (command === 'account-revoke') { if (!flags.id) throw new Error('--id required.'); await runtime.accounts.revoke(flags.id); process.stdout.write('Account revoked.\n'); return; }
  if (command === 'github-connect') {
    if (!flags.owner || !flags.repo || !flags['github-login'] || !flags['github-token-file']) throw new Error('GitHub owner/repo/login/credential mapping required.');
    if (!!flags['public-writer-login'] !== !!flags['public-writer-token-file']) throw new Error('Supply both public-intake credential fields.');
    const token = await runtime.defaultCredential(); const { principal } = await runtime.service.identity(token);
    if (principal.role !== 'admin') throw new Error('Administrator required.');
    const source = await runtime.service.state(token);
    const github = new GitHubDocumentStore({ owner: flags.owner, repo: flags.repo, branch: flags.branch ?? 'main', path: flags['workspace-file'] ?? 'data-form/workspace.json',
      expectedLogin: flags['github-login'], token: () => readSecretFile(resolve(flags['github-token-file'] ?? '')), validate: value => workspace.parse(value),
      allowPublicRepository: flags['allow-public-data-repository'] === true });
    const destination = await github.read();
    if (destination && destination.data.id !== runtime.actualPolicy.workspaceId) throw new Error('Repository belongs to another workspace.');
    if (!destination) {
      if (!flags['initialize-remote']) throw new Error('Remote workspace missing; explicit --initialize-remote required.');
      if ((source.data.forms.length || source.data.items.length) && !flags['copy-workspace']) throw new Error('Explicit --copy-workspace required for existing data.');
      await github.compareAndSwap(null, source.data);
    }
    if (!!flags['public-writer-login'] !== !!flags['public-writer-token-file']) throw new Error('Supply both public-intake credential fields.');
    await runtime.accounts.mapGithub(principal.id, flags['github-login'], resolve(flags['github-token-file']));
    const config = runtimeConfig.parse({ ...runtime.config, storage: { kind: 'github', owner: flags.owner, repo: flags.repo, branch: flags.branch ?? 'main', path: flags['workspace-file'] ?? 'data-form/workspace.json',
      allowPublicRepository: flags['allow-public-data-repository'] === true,
      publicWriter: flags['public-writer-login'] ? { login: flags['public-writer-login'], tokenFile: resolve(flags['public-writer-token-file'] ?? '') } : undefined } });
    const { atomicWritePrivateConfig } = await import('./runtime.js');
    await atomicWritePrivateConfig(resolve(flags.config), config);
    process.stdout.write('GitHub workspace connected. Restart the service to use the new trusted configuration.\n'); return;
  }
  if (command === 'host-key-init') {
    if (!flags['token-file']) throw new Error('Supply new --token-file for private host approval key.');
    await writeFile(resolve(flags['token-file']), randomBytes(32).toString('base64url') + '\n', { mode: 0o600, flag: 'wx' });
    process.stdout.write('Host approval key created. Configure its private path in the runtime.\n'); return;
  }
  if (command === 'host-approve') {
    if (!flags['plan-id'] || !flags['operation-id'] || !flags['proof-file']) throw new Error('Supply plan ID, operation ID and new private proof file.');
    const token = flags['token-file'] ? await readSecretFile(resolve(flags['token-file'])) : await runtime.defaultCredential();
    const action = flags['approval-action'] ?? 'update';
    if (!['update', 'rollback', 'update-with-rollback'].includes(action)) throw new Error('Invalid approval action.');
    const actions: Array<'update' | 'rollback'> = action === 'update-with-rollback' ? ['update', 'rollback'] : [action as 'update' | 'rollback'];
    const result = await signHostApproval(runtime, token, flags['plan-id'], flags['operation-id'], actions);
    await writeFile(resolve(flags['proof-file']), JSON.stringify(result) + '\n', { mode: 0o600, flag: 'wx' });
    process.stdout.write(JSON.stringify({ approvalFile: resolve(flags['proof-file']), expiresAt: result.expiresAt }) + '\n'); return;
  }
  if (command === 'stdio') {
    const token = flags['token-file'] ? await readSecretFile(resolve(flags['token-file'])) : await runtime.defaultCredential();
    await runtime.service.identity(token);
    const server = createDataFormMcpServer(runtime.service, async () => token, { outbox: runtime.outbox, hosts: await createHostRuntime(runtime, token) });
    await server.connect(new StdioServerTransport(undefined, undefined, { maxBufferSize: 300000 })); return;
  }
  if (command === 'serve') {
    if (runtime.config.hostConfigFile) throw new Error('Keep privileged host updates in a separate local stdio host-agent configuration, outside the public app service.');
    const settings = runtime.config.server; const origin = new URL(runtime.actualPolicy.publicOrigin);
    const tls = origin.protocol === 'https:';
    if (!tls && !['127.0.0.1', '::1'].includes(settings.bind)) throw new Error('Plain HTTP may bind only to loopback. Public hosting requires TLS.');
    if (Number(origin.port || (tls ? 443 : 80)) !== settings.port) throw new Error('Server port differs from central policy origin.');
    let localLaunch;
    if (flags['local-open']) {
      if (!flags['launch-file'] || !['127.0.0.1','::1'].includes(settings.bind) || !['127.0.0.1','localhost','[::1]'].includes(origin.hostname)) throw new Error('Private local launch requires loopback and a new private --launch-file.');
      const credential = await runtime.defaultCredential(); await runtime.service.identity(credential);
      const code = randomBytes(32).toString('base64url');
      localLaunch = { codeHash: sha256(code), credential, expiresAt: Date.now() + 60000 };
      const output = resolve(flags['launch-file']);
      await writeFile(output, origin.origin + '/local?code=' + code + '\n', { mode:0o600, flag:'wx' });
      process.stderr.write('One-use local launch URL saved to the requested private file; expires in one minute.\n');
    }
    const handler = createDataFormHandler(runtime.service, { outbox: runtime.outbox, localLaunch });
    let server;
    if (tls) {
      if (!settings.tlsCertificateFile || !settings.tlsKeyFile) throw new Error('HTTPS requires certificate and private key files.');
      const key = await readSecretFile(runtime.path(settings.tlsKeyFile));
      server = createTlsServer({ cert: await readFile(runtime.path(settings.tlsCertificateFile)), key, minVersion: 'TLSv1.2' }, handler);
    } else server = createServer(handler);
    server.requestTimeout = 15000; server.headersTimeout = 10000; server.keepAliveTimeout = 5000;
    server.listen(settings.port, settings.bind, () => process.stderr.write(`Data Form listening at ${origin.origin}\n`));
    const stop = () => { server.close(); server.closeIdleConnections(); };
    process.once('SIGTERM', stop); process.once('SIGINT', stop); return;
  }
  throw new Error('Unknown command.');
}
main().catch(() => { process.stderr.write('Data Form command failed. Verify private configuration, central policy, credentials, paths and selected command.\n'); process.exitCode = 1; });

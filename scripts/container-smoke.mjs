// Runs only against disposable local state with no network/host credentials.
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
const run = promisify(execFile);
const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const root = await mkdtemp(join(tmpdir(), 'data-form-container-'));
let server;
let client;
try {
  const policyFile = join(root, 'policy.json');
  const receipt = JSON.parse((await run(process.execPath, [cli, 'policy-create', '--policy-output', policyFile, '--public-origin', 'http://127.0.0.1:8787', '--public-forms'])).stdout);
  const state = join(root, 'state');
  await run(process.execPath, [cli, 'init', '--directory', state, '--policy', policyFile, '--policy-sha256', receipt.policySha256]);
  server = spawn(process.execPath, [cli, 'serve', '--config', join(state, 'config.json')], { stdio: ['ignore', 'ignore', 'ignore'] });
  let ready = false;
  for (let i = 0; i < 100; i++) {
    try { if ((await fetch('http://127.0.0.1:8787/healthz')).ok) { ready = true; break; } } catch {}
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.ok(ready, 'Disposable container service did not start');
  const token = (await readFile(join(state, 'owner.credential'), 'utf8')).trim();
  assert.equal((await fetch('http://127.0.0.1:8787/api/workspace')).status, 401);
  client = new Client({ name: 'container-fixture', version: '1' });
  await client.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:8787/mcp'), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  const call = async (name, args) => {
    const result = await client.callTool({ name, arguments: args });
    assert.notEqual(result.isError, true, name + ' failed');
    return JSON.parse(result.content[0].text);
  };
  const draft = await call('preview_change', { change: { action: 'create_form', title: 'Container fixture', fields: [{ id: 'message', label: 'Message', type: 'text', required: true }] } });
  const apply = plan => call('apply_change', { previewId: plan.previewId, confirmationHash: plan.confirmationHash, operationId: randomUUID() });
  const created = await apply(draft);
  await apply(await call('preview_change', { change: { action: 'publish_form', formId: created.entityId } }));
  const response = await fetch(`http://127.0.0.1:8787/api/public/forms/${created.entityId}/submit`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requestId: randomUUID(), values: { message: 'Synthetic container submission' } }) });
  assert.equal(response.status, 201);
  const queried = await call('query_items', {});
  assert.equal(queried.items.length, 1);
  console.log('Container smoke passed: isolated account, real SDK HTTP, form publication, public submission and authorized record read.');
} finally {
  await client?.close().catch(() => {});
  if (server && server.exitCode === null) {
    server.kill('SIGTERM');
    await Promise.race([new Promise(resolve => server.once('exit', resolve)), new Promise(resolve => setTimeout(resolve, 2000))]);
    if (server.exitCode === null) server.kill('SIGKILL');
  }
  await rm(root, { recursive: true, force: true });
}

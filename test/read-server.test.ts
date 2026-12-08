import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createProjectReadMcpServer, type ProjectReadBackend, type ProjectReadScope } from '../src/index.js';

const normal = (): ProjectReadScope => ({ userId: 'fixture-user', orgId: 'fixture-org', projectId: 'fixture-project', role: 'viewer' });
async function fixture(run: (client: Client, state: State) => Promise<void>) {
  const state: State = { scope: normal(), allowed: true, fail: false, authFail: false, calls: [] };
  const backend: ProjectReadBackend = {
    async canReadProject(scope) { return state.allowed && scope.projectId === 'fixture-project' && !scope.isPlatformOwner; },
    async executeRead(name, args, scope) {
      if (state.fail) throw new Error('sensitive upstream detail');
      state.calls.push({ name, args, scope });
      return JSON.stringify({ name, project: scope.projectId, items: ['synthetic-item'] });
    },
  };
  const server = createProjectReadMcpServer(async () => {
    if (state.authFail) throw new Error('sensitive upstream detail');
    return state.scope;
  }, backend);
  const client = new Client({ name: 'synthetic-protocol-test', version: '1' });
  const [left, right] = InMemoryTransport.createLinkedPair();
  await server.connect(right); await client.connect(left);
  try { await run(client, state); } finally { await client.close(); await server.close(); }
}
interface State {
  scope: ProjectReadScope | null;
  allowed: boolean;
  fail: boolean;
  authFail: boolean;
  calls: Array<{ name: string; args: Readonly<Record<string, unknown>>; scope: Readonly<ProjectReadScope> }>;
}

test('SDK discovers exactly three read-only tools and no mutation executor', async () => fixture(async client => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(x => x.name).sort(), ['get_project_summary', 'query_items', 'summarize_activity']);
  assert.ok(tools.every(x => x.annotations?.readOnlyHint && !x.annotations?.destructiveHint));
  assert.equal((await client.callTool({ name: 'delete_item', arguments: {} })).isError, true);
}));
test('all three tools call the scoped backend through the real SDK', async () => fixture(async (client, state) => {
  for (const [name, args] of [
    ['query_items', { limit: 10, queueName: 'Inbox' }],
    ['get_project_summary', { projectName: 'Synthetic project' }],
    ['summarize_activity', { fromDate: '2026-01-01', toDate: '2026-01-02' }],
  ] as const) {
    const result = await client.callTool({ name, arguments: args });
    assert.notEqual(result.isError, true);
    assert.match(JSON.stringify(result), /synthetic-item/);
  }
  assert.equal(state.calls.length, 3);
  assert.ok(state.calls.every(x => x.scope.orgId === 'fixture-org' && x.scope.projectId === 'fixture-project'));
}));
test('revoked authentication fails closed on a later call', async () => fixture(async (client, state) => {
  await client.callTool({ name: 'query_items', arguments: {} });
  state.scope = null;
  assert.equal((await client.callTool({ name: 'query_items', arguments: {} })).isError, true);
  assert.equal(state.calls.length, 1);
}));
test('live access revocation is checked for each call', async () => fixture(async (client, state) => {
  await client.callTool({ name: 'query_items', arguments: {} });
  state.allowed = false;
  assert.equal((await client.callTool({ name: 'query_items', arguments: {} })).isError, true);
  assert.equal(state.calls.length, 1);
}));
for (const key of ['userId', 'orgId', 'projectId'] as const) {
  test(`an established session cannot change ${key}`, async () => fixture(async (client, state) => {
    await client.callTool({ name: 'query_items', arguments: {} });
    state.scope = { ...normal(), [key]: 'different' };
    assert.equal((await client.callTool({ name: 'query_items', arguments: {} })).isError, true);
    assert.equal(state.calls.length, 1);
  }));
}
test('platform widening is disabled before the trusted backend is invoked', async () => fixture(async (client, state) => {
  state.scope = { ...normal(), isPlatformOwner: true };
  assert.notEqual((await client.callTool({ name: 'query_items', arguments: {} })).isError, true);
  assert.equal(state.calls[0]?.scope.isPlatformOwner, false);
}));
test('strict schemas reject authority fields, invalid limits, dates and reversed dates before data access', async () => fixture(async (client, state) => {
  for (const [name, args] of [
    ['query_items', { orgId: 'foreign', projectId: 'foreign' }],
    ['query_items', { limit: 101 }], ['query_items', { limit: 1.5 }],
    ['query_items', { limit: -1 }], ['query_items', { status: 'invalid' }],
    ['get_project_summary', { projectName: '' }],
    ['summarize_activity', { fromDate: '2026-02-30' }],
    ['summarize_activity', { fromDate: '2026-02-02', toDate: '2026-01-01' }],
  ] as const) assert.equal((await client.callTool({ name, arguments: args })).isError, true);
  assert.equal(state.calls.length, 0);
}));
test('backend and authentication failures redact upstream details', async () => fixture(async (client, state) => {
  for (const key of ['fail', 'authFail'] as const) {
    state[key] = true;
    const result = await client.callTool({ name: 'query_items', arguments: {} });
    assert.equal(result.isError, true);
    assert.doesNotMatch(JSON.stringify(result), /sensitive upstream detail/);
    state[key] = false;
  }
}));
test('missing required identity values never reach data readers', async () => fixture(async (client, state) => {
  for (const key of ['userId', 'orgId', 'projectId'] as const) {
    state.scope = { ...normal(), [key]: '' };
    assert.equal((await client.callTool({ name: 'query_items', arguments: {} })).isError, true);
  }
  assert.equal(state.calls.length, 0);
}));
test('a fresh instance can bind independently without changing another session', async () => fixture(async (first, state) => {
  await first.callTool({ name: 'query_items', arguments: {} });
  await fixture(async second => {
    assert.notEqual((await second.callTool({ name: 'query_items', arguments: {} })).isError, true);
  });
  assert.notEqual((await first.callTool({ name: 'query_items', arguments: {} })).isError, true);
  assert.equal(state.calls.length, 2);
}));

import test from 'node:test';
import assert from 'node:assert/strict';
import { GitHubDocumentStore, GitHubStoreError, type GitHubDocumentStoreOptions } from '../src/storage/github.js';
import { StoreConflict } from '../src/storage/contracts.js';

type Workspace = { title: string };
const sha = 'a'.repeat(40);
const newer = 'b'.repeat(40);
const secret = 'synthetic-credential-never-in-error';
const user = () => Response.json({ login: 'fixture-owner' });
const permissions = (write = true) => Response.json({ private: true, permissions: { pull: true, push: write } });
const document = (data: unknown = { title: 'Synthetic workspace' }, revision = sha) => {
  const json = JSON.stringify(data);
  return Response.json({ type: 'file', sha: revision, size: Buffer.byteLength(json), encoding: 'base64', content: Buffer.from(json).toString('base64') });
};
const validate = (data: unknown): Workspace => {
  if (!data || typeof data !== 'object' || !('title' in data) || typeof data.title !== 'string') throw new Error('private schema diagnostics');
  return { title: data.title };
};
function setup(responses: Array<Response | ((init?: RequestInit) => Response | Promise<Response>)>, overrides: Partial<GitHubDocumentStoreOptions<Workspace>> = {}) {
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const fetcher = (async (input: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    const response = responses.shift();
    if (!response) throw new Error(`unexpected request ${secret}`);
    return typeof response === 'function' ? response(init) : response;
  }) as typeof fetch;
  const store = new GitHubDocumentStore<Workspace>({ owner: 'fixture-owner', repo: 'fixture-repo', path: 'workspace/data.json',
    branch: 'main', expectedLogin: 'fixture-owner', token: async () => secret, validate, fetch: fetcher, ...overrides });
  return { store, calls };
}

test('reads exact file/ref after checking identity and repository permissions', async () => {
  const { store, calls } = setup([user(), permissions(), document()]);
  assert.deepEqual(await store.read(), { data: { title: 'Synthetic workspace' }, revision: sha });
  assert.deepEqual(calls.map(x => x.url), ['https://api.github.com/user', 'https://api.github.com/repos/fixture-owner/fixture-repo', 'https://api.github.com/repos/fixture-owner/fixture-repo/contents/workspace/data.json?ref=main']);
  for (const call of calls) {
    assert.equal(call.init?.redirect, 'error');
    assert.equal(call.init?.cache, 'no-store');
    assert.equal((call.init?.headers as Record<string, string>).Authorization, `Bearer ${secret}`);
  }
});

test('rechecks token, user and permissions on every read including revocation', async () => {
  let tokenCalls = 0;
  const { store, calls } = setup([user(), permissions(), document(), new Response(secret, { status: 401 })], { token: async () => { tokenCalls++; return secret; } });
  await store.read();
  await assert.rejects(store.read(), GitHubStoreError);
  assert.equal(tokenCalls, 2);
  assert.equal(calls.length, 4);
});

test('denies foreign user before repository or contents access', async () => {
  const { store, calls } = setup([Response.json({ login: 'someone-else' })]);
  await assert.rejects(store.read(), GitHubStoreError);
  assert.equal(calls.length, 1);
});

test('installation-token failure cannot bypass user identity', async () => {
  const { store, calls } = setup([new Response(secret, { status: 403 })]);
  await assert.rejects(store.read(), error => error instanceof GitHubStoreError && !String(error).includes(secret));
  assert.equal(calls.length, 1);
});

for (const status of [401, 403, 404]) {
  test(`repository status ${status} is access denied, never a missing workspace`, async () => {
    const { store, calls } = setup([user(), new Response(secret, { status })]);
    await assert.rejects(store.read(), GitHubStoreError);
    assert.equal(calls.length, 2);
  });
}

test('missing file rechecks access before returning null', async () => {
  const { store, calls } = setup([user(), permissions(), new Response(null, { status: 404 }), user(), permissions()]);
  assert.equal(await store.read(), null);
  assert.equal(calls.length, 5);
});

test('revoked repository during a missing-file request fails closed', async () => {
  const { store } = setup([user(), permissions(), new Response(null, { status: 404 }), user(), new Response(null, { status: 404 })]);
  await assert.rejects(store.read(), GitHubStoreError);
});

test('read-only collaborator can read but cannot PUT workspace contents', async () => {
  const { store, calls } = setup([user(), permissions(false), document(), user(), permissions(false)]);
  await store.read();
  await assert.rejects(store.compareAndSwap(sha, { title: 'Changed' }), GitHubStoreError);
  assert.ok(calls.every(x => x.init?.method !== 'PUT'));
});

test('write sends only configured branch, exact SHA and validated document', async () => {
  const { store, calls } = setup([user(), permissions(), Response.json({ content: { sha: newer } })]);
  assert.equal(await store.compareAndSwap(sha, { title: 'Changed' }), newer);
  const request = calls[2];
  assert.equal(request?.init?.method, 'PUT');
  const payload = JSON.parse(String(request?.init?.body));
  assert.equal(payload.sha, sha);
  assert.equal(payload.branch, 'main');
  assert.deepEqual(JSON.parse(Buffer.from(payload.content, 'base64').toString()), { title: 'Changed' });
  assert.equal(request?.url, 'https://api.github.com/repos/fixture-owner/fixture-repo/contents/workspace/data.json');
});

for (const status of [409, 422]) {
  test(`stale/create collision ${status} is a conflict with no blind retry`, async () => {
    const { store, calls } = setup([user(), permissions(), new Response(secret, { status })]);
    await assert.rejects(store.compareAndSwap(sha, { title: 'Changed' }), StoreConflict);
    assert.equal(calls.length, 3);
  });
}

test('create omits SHA so GitHub rejects an existing file instead of overwriting it', async () => {
  const { store, calls } = setup([user(), permissions(), new Response(secret, { status: 422 })]);
  await assert.rejects(store.compareAndSwap(null, { title: 'First' }), StoreConflict);
  assert.equal('sha' in JSON.parse(String(calls[2]?.init?.body)), false);
});

test('concurrent clients retain CAS semantics', async () => {
  let persisted = sha;
  const responses = () => [user(), permissions(), () => {
    if (persisted !== sha) return new Response(null, { status: 409 });
    persisted = newer;
    return Response.json({ content: { sha: newer } });
  }];
  const one = setup(responses()); const two = setup(responses());
  const results = await Promise.allSettled([one.store.compareAndSwap(sha, { title: 'one' }), two.store.compareAndSwap(sha, { title: 'two' })]);
  assert.equal(results.filter(x => x.status === 'fulfilled').length, 1);
  assert.equal(results.filter(x => x.status === 'rejected' && x.reason instanceof StoreConflict).length, 1);
});

test('invalid document, token and revision never leak validation/credential text', async () => {
  const { store, calls } = setup([]);
  await assert.rejects(store.compareAndSwap('bad', { title: 'test' }), GitHubStoreError);
  await assert.rejects(store.compareAndSwap(null, { title: 1 } as unknown as Workspace), error => error instanceof GitHubStoreError && !String(error).includes('private schema'));
  assert.equal(calls.length, 0);
  const broken = setup([], { token: async () => { throw new Error(secret); } });
  await assert.rejects(broken.store.read(), error => error instanceof GitHubStoreError && !String(error).includes(secret));
  const newline = setup([], { token: async () => 'token\nInjected: header' });
  await assert.rejects(newline.store.read(), GitHubStoreError);
  assert.equal(newline.calls.length, 0);
});

test('rejects oversized content, invalid base64 and schema failures', async () => {
  for (const contents of [
    Response.json({ type: 'file', sha, size: 100, encoding: 'base64', content: 'x'.repeat(200) }),
    Response.json({ type: 'file', sha, size: 1, encoding: 'base64', content: '%bad' }),
    document({ other: 'shape' }),
  ]) {
    const { store } = setup([user(), permissions(), contents], { maxDocumentBytes: 64 });
    await assert.rejects(store.read(), GitHubStoreError);
  }
});

test('bounds response bytes even with no Content-Length header', async () => {
  const { store } = setup([new Response('x'.repeat(40_000))]);
  await assert.rejects(store.read(), GitHubStoreError);
});

test('declared excessive response size fails before reading', async () => {
  const { store } = setup([new Response('{}', { headers: { 'content-length': '5000000' } })]);
  await assert.rejects(store.read(), GitHubStoreError);
});

test('deadline aborts fetch and redacts upstream details', async () => {
  const { store } = setup([init => new Promise<Response>((_, reject) => {
    init?.signal?.addEventListener('abort', () => reject(new Error(secret)), { once: true });
  })], { timeoutMs: 5 });
  await assert.rejects(store.read(), error => error instanceof GitHubStoreError && !String(error).includes(secret));
});

test('redirect policy prevents credentials following another origin', async () => {
  const { store, calls } = setup([new Response(null, { status: 302, headers: { Location: 'https://example.invalid/' } })]);
  await assert.rejects(store.read(), GitHubStoreError);
  assert.equal(calls[0]?.init?.redirect, 'error');
  assert.equal(calls.length, 1);
});

test('configuration rejects traversal and alternate production origins', () => {
  for (const override of [
    { path: '../secret' }, { path: 'foo//bar' }, { path: '/absolute' }, { path: 'foo%2Fbar' },
    { owner: 'name/other' }, { repo: '..' }, { branch: 'main?x=1' }, { branch: 'main..other' },
    { apiBase: 'https://example.invalid' }, { apiBase: 'https://api.github.com@evil.invalid' },
    { apiBase: 'https://api.github.com/v1' }, { apiBase: ':sensitive' },
  ]) assert.throws(() => setup([], override), GitHubStoreError);
});

test('explicit loopback test API is allowed only with injected fetch', async () => {
  assert.throws(() => new GitHubDocumentStore({ owner: 'fixture-owner', repo: 'repo', path: 'file.json', branch: 'main', expectedLogin: 'fixture-owner', token: async () => secret, validate, apiBase: 'http://127.0.0.1:1234' }), GitHubStoreError);
  const { store, calls } = setup([user(), permissions(), document()], { apiBase: 'http://127.0.0.1:1234' });
  assert.ok(await store.read());
  assert.equal(calls[0]?.url, 'http://127.0.0.1:1234/user');
});


test('public workspace repositories are rejected for reads and writes by default', async () => {
  for (const write of [false, true]) {
    const { store, calls } = setup([user(), Response.json({ private: false, permissions: { pull: true, push: true } })]);
    await assert.rejects(write ? store.compareAndSwap(sha, { title: 'Changed' }) : store.read(), GitHubStoreError);
    assert.equal(calls.length, 2);
    assert.ok(calls.every(call => call.init?.method !== 'PUT'));
  }
});

test('a repository becoming public is rejected on the next authorization check', async () => {
  const { store, calls } = setup([user(), permissions(), document(), user(), Response.json({ private: false, permissions: { pull: true, push: true } })]);
  await store.read();
  await assert.rejects(store.compareAndSwap(sha, { title: 'Changed' }), GitHubStoreError);
  assert.equal(calls.length, 5);
  assert.ok(calls.every(call => call.init?.method !== 'PUT'));
});

test('public repository use requires an explicit trusted-host opt-in', async () => {
  const publicPermissions = () => Response.json({ private: false, permissions: { pull: true, push: true } });
  const { store } = setup([user(), publicPermissions(), document(), user(), publicPermissions(), Response.json({ content: { sha: newer } })], { allowPublicRepository: true });
  assert.ok(await store.read());
  assert.equal(await store.compareAndSwap(sha, { title: 'Intentionally public data' }), newer);
});

test('unknown repository visibility fails closed even when public use is opted in', async () => {
  const { store } = setup([user(), Response.json({ permissions: { pull: true, push: true } })], { allowPublicRepository: true });
  await assert.rejects(store.read(), GitHubStoreError);
  assert.throws(() => setup([], { allowPublicRepository: 'yes' as unknown as boolean }), GitHubStoreError);
});

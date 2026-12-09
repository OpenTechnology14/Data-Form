import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdtemp, rm, readFile, writeFile, symlink, realpath } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { HostUpdateController, DockerComposeDriver, type ManagementSecurityContext, type HostDriver, type HostStatus, type CommandRunner } from '../src/hosting/index.js';

const before = 'registry.example/app@sha256:' + 'a'.repeat(64);
const after = 'registry.example/app@sha256:' + 'b'.repeat(64);
const policy = (): ManagementSecurityContext => ({ moduleId: 'AR-NETSEC-01', revision: 'r1', principalId: 'owner', allowedActions: ['host:read', 'host:update', 'host:rollback'], targets: [{ hostId: 'host1', imageDigests: [before, after] }, { hostId: 'host2', imageDigests: [before, after] }] });
class FakeDriver implements HostDriver {
  image = before;
  revision = 'config1';
  compatible = true;
  events: string[] = [];
  unhealthy = false;
  failApply = false;
  backupHook?: () => void;
  applyingHook?: (signal: AbortSignal) => Promise<void>;
  async status(): Promise<HostStatus> { return { image: this.image, configRevision: this.revision, healthy: this.image === before || !this.unhealthy }; }
  async preflight() { return { ready: true, rollbackCompatible: this.compatible }; }
  async backup() { this.events.push('backup'); this.backupHook?.(); return 'backup1'; }
  async apply(_host: string, image: string, signal: AbortSignal) { this.events.push('apply'); this.image = image; await this.applyingHook?.(signal); if (this.failApply) throw new Error('secret database token'); }
  async health() { return this.image === before || !this.unhealthy; }
  async rollback(_host: string, image: string) { this.events.push('rollback'); this.image = image; }
}
async function fixture(run: (state: { root: string; driver: FakeDriver; controller: HostUpdateController; context: { value: ManagementSecurityContext | null } }) => Promise<void>) {
  const root = await mkdtemp(join(tmpdir(), 'host-update-'));
  const driver = new FakeDriver(); const context: { value: ManagementSecurityContext | null } = { value: policy() };
  const controller = new HostUpdateController({ journalRoot: root, driver, authorize: async () => context.value,
    approve: async request => request.proof === `${request.operationId}:${request.plan.id}:${request.principalId}` });
  try { await run({ root, driver, controller, context }); } finally { await rm(root, { recursive: true, force: true }); }
}
const approval = (operation: string, planId: string) => `${operation}:${planId}:owner`;

test('pinned authorized update persists success and exact retries never rerun actions', async () => fixture(async ({ controller, driver }) => {
  const plan = await controller.plan('host1', after);
  const result = await controller.execute(plan.id, 'operation1', approval('operation1', plan.id));
  assert.equal(result.state, 'succeeded');
  assert.deepEqual(driver.events, ['backup', 'apply']);
  assert.deepEqual(await controller.execute(plan.id, 'operation1', 'unused-for-read-replay'), result);
  assert.deepEqual(driver.events, ['backup', 'apply']);
  assert.deepEqual(await controller.status('operation1'), result);
}));
test('target, module, action and digest restrictions fail before host mutation', async () => fixture(async ({ controller, driver, context }) => {
  await assert.rejects(controller.plan('foreign', after));
  await assert.rejects(controller.plan('host1', 'registry.example/app:latest'));
  context.value = { ...policy(), moduleId: 'wrong' as 'AR-NETSEC-01' };
  await assert.rejects(controller.plan('host1', after));
  context.value = { ...policy(), allowedActions: ['host:read'] };
  await assert.rejects(controller.plan('host1', after));
  assert.deepEqual(driver.events, []);
}));
test('approval is bound to plan/operation/principal and policy revision', async () => fixture(async ({ controller, driver, context }) => {
  const plan = await controller.plan('host1', after);
  await assert.rejects(controller.execute(plan.id, 'op1', approval('different', plan.id)));
  context.value = { ...policy(), revision: 'r2' };
  await assert.rejects(controller.execute(plan.id, 'op1', approval('op1', plan.id)));
  context.value = { ...policy(), principalId: 'other' };
  await assert.rejects(controller.execute(plan.id, 'op1', approval('op1', plan.id)));
  assert.deepEqual(driver.events, []);
}));
test('idempotency key cannot alias another plan, host or caller', async () => fixture(async ({ controller, context }) => {
  const first = await controller.plan('host1', after);
  await controller.execute(first.id, 'op1', approval('op1', first.id));
  const second = await controller.plan('host2', before);
  await assert.rejects(controller.execute(second.id, 'op1', approval('op1', second.id)), /conflict/);
  context.value = { ...policy(), principalId: 'other' };
  await assert.rejects(controller.status('op1'), /denied/);
}));
test('stale config stops before backup and apply', async () => fixture(async ({ controller, driver }) => {
  const plan = await controller.plan('host1', after); driver.revision = 'changed';
  assert.equal((await controller.execute(plan.id, 'op1', approval('op1', plan.id))).state, 'failed');
  assert.deepEqual(driver.events, []);
}));
test('revocation during backup blocks application', async () => fixture(async ({ controller, driver, context }) => {
  const plan = await controller.plan('host1', after);
  driver.backupHook = () => { context.value = null; };
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id));
  assert.equal(result.state, 'failed'); assert.deepEqual(driver.events, ['backup']);
}));
test('health failure rolls back only with compatible data and approved rollback', async () => fixture(async ({ controller, driver }) => {
  const plan = await controller.plan('host1', after); driver.unhealthy = true;
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id));
  assert.equal(result.state, 'rolled_back');
  assert.deepEqual(driver.events, ['backup', 'apply', 'rollback']);
}));
test('incompatible migration holds host after failed health and recovery is blocked', async () => fixture(async ({ controller, driver }) => {
  driver.compatible = false; driver.unhealthy = true;
  const plan = await controller.plan('host1', after);
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id));
  assert.equal(result.state, 'needs_recovery'); assert.deepEqual(driver.events, ['backup', 'apply']);
  await assert.rejects(controller.recover('op1', approval('op1', plan.id)), /operator/);
  const next = await controller.plan('host1', before);
  await assert.rejects(controller.execute(next.id, 'op2', approval('op2', next.id)), /busy/);
}));
test('host lock rejects overlap and recovery while original process is active', async () => fixture(async ({ controller, driver }) => {
  let entered: () => void = () => {}; const started = new Promise<void>(resolve => { entered = resolve; });
  let release: () => void = () => {}; const gate = new Promise<void>(resolve => { release = resolve; });
  driver.applyingHook = async () => { entered(); await gate; };
  const plan = await controller.plan('host1', after);
  const run = controller.execute(plan.id, 'op1', approval('op1', plan.id)); await started;
  await assert.rejects(controller.execute(plan.id, 'op2', approval('op2', plan.id)), /busy/);
  await assert.rejects(controller.recover('op1', approval('op1', plan.id)), /operator/);
  release(); assert.equal((await run).state, 'succeeded');
}));
test('aborted partial apply remains held and a fresh controller explicitly recovers', async () => fixture(async ({ controller, driver, root, context }) => {
  const abort = new AbortController();
  driver.applyingHook = async () => abort.abort();
  const plan = await controller.plan('host1', after);
  const first = await controller.execute(plan.id, 'op1', approval('op1', plan.id), abort.signal);
  assert.equal(first.state, 'needs_recovery');
  const restarted = new HostUpdateController({ journalRoot: root, driver, authorize: async () => context.value, approve: async request => request.proof === approval(request.operationId, request.plan.id) });
  assert.equal((await restarted.execute(plan.id, 'op1', 'replay')).state, 'needs_recovery');
  assert.equal((await restarted.recover('op1', approval('op1', plan.id))).state, 'rolled_back');
  assert.deepEqual(driver.events, ['backup', 'apply', 'rollback']);
}));
test('deadline aborts a signal-aware apply and retains recovery state', async () => fixture(async ({ driver, root, context }) => {
  driver.applyingHook = signal => new Promise<void>((resolve, reject) => {
    const timer = setTimeout(resolve, 5000);
    signal.addEventListener('abort', () => { clearTimeout(timer); reject(new Error('private command details')); }, { once: true });
  });
  const controller = new HostUpdateController({ journalRoot: root, driver, authorize: async () => context.value,
    approve: async request => request.proof === approval(request.operationId, request.plan.id), timeoutMs: 500 });
  const plan = await controller.plan('host1', after);
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id));
  assert.equal(result.state, 'needs_recovery'); assert.equal(await controller.journal.lockOwner('host1'), 'op1');
}));
test('journal denies a symlink root and results do not contain driver exception details', async () => fixture(async ({ controller, driver, root }) => {
  driver.failApply = true;
  const plan = await controller.plan('host1', after);
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id));
  assert.doesNotMatch(JSON.stringify(result), /secret|token/);
  const link = root + '-link'; await symlink(root, link);
  try {
    const unsafe = new HostUpdateController({ journalRoot: link, driver, authorize: async () => policy(), approve: async () => true });
    await assert.rejects(unsafe.plan('host1', after));
  } finally { await rm(link); }
}));
test('expired plan does not reach host mutation', async () => fixture(async ({ controller, driver }) => {
  const plan = await controller.plan('host1', after);
  await controller.journal.write('plans', { ...plan, expiresAt: '2000-01-01T00:00:00.000Z' });
  await assert.rejects(controller.execute(plan.id, 'op1', approval('op1', plan.id)), /approval/);
  assert.deepEqual(driver.events, []);
}));
test('interrupted journal with a dead process owner is recovered without replaying apply', async () => fixture(async ({ controller, driver, root }) => {
  const plan = await controller.plan('host1', after);
  await controller.journal.lock('host1', 'op1');
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  assert.equal(dead.status, 0);
  await writeFile(join(root, 'locks', 'host1', 'owner'), JSON.stringify({ operationId: 'op1', pid: Number(dead.stdout), active: true }), { mode: 0o600 });
  await controller.journal.createOperation({ id: 'op1', planId: plan.id, principalId: 'owner', hostId: 'host1', state: 'applying', backupId: 'backup1', updatedAt: new Date().toISOString() });
  driver.image = after;
  const result = await controller.recover('op1', approval('op1', plan.id));
  assert.equal(result.state, 'rolled_back'); assert.deepEqual(driver.events, ['rollback']);
}));
test('an already-cancelled operation never reaches backup or apply', async () => fixture(async ({ controller, driver }) => {
  const plan = await controller.plan('host1', after); const abort = new AbortController(); abort.abort();
  const result = await controller.execute(plan.id, 'op1', approval('op1', plan.id), abort.signal);
  assert.equal(result.state, 'failed'); assert.equal(result.reason, 'cancelled'); assert.deepEqual(driver.events, []);
}));
test('Docker driver uses exact exec args, pinned image and isolated environment without shell', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'compose-driver-'))); const compose = join(root, 'compose.yml');
  await writeFile(compose, 'services:\n  app:\n    image: ${DATA_FORM_IMAGE}\n', { mode: 0o600 });
  const calls: Array<{ file: string; args: readonly string[]; env: NodeJS.ProcessEnv }> = [];
  const runner: CommandRunner = async (file, args, options) => {
    calls.push({ file, args, env: options.env });
    if (args.includes('config')) return JSON.stringify({ services: { app: { image: options.env.DATA_FORM_IMAGE } } });
    if (args.includes('ps')) return JSON.stringify([{ ID: 'a'.repeat(64), State: 'running', Health: 'healthy' }]);
    if (args.includes('inspect')) return JSON.stringify(before);
    return '';
  };
  const driver = new DockerComposeDriver({ dockerBinary: '/usr/bin/docker', hosts: [{ hostId: 'host1', composeFile: compose, composeSha256: createHash('sha256').update(await readFile(compose)).digest('hex'), projectName: 'owned', service: 'app', allowedImages: [before, after] }],
    backups: { async create() { return 'backup1'; }, async verify() { return true; }, async rollbackCompatible() { return true; } }, applicationHealth: async () => true, runner });
  try {
    assert.equal((await driver.preflight('host1', after, AbortSignal.timeout(1000))).ready, true);
    await driver.apply('host1', after, AbortSignal.timeout(1000));
    const pull = calls.find(call => call.args.includes('pull')); assert.ok(pull);
    assert.equal(pull.env.DATA_FORM_IMAGE, after);
    assert.deepEqual(Object.keys(pull.env).sort(), ['DATA_FORM_IMAGE', 'PATH']);
    assert.equal(pull.file, '/usr/bin/docker');
    assert.ok(pull.args.includes('/dev/null'));
    assert.ok(calls.some(call => call.args.includes('--no-build') && call.args.includes('--no-deps') && call.args.includes('--wait')));
    await assert.rejects(driver.apply('host1', 'image:latest', AbortSignal.timeout(1000)));
    assert.equal(await driver.health('host1', AbortSignal.timeout(1000)), true);
    await writeFile(compose, 'services: {}\n', { mode: 0o600 });
    await assert.rejects(driver.apply('host1', after, AbortSignal.timeout(1000)), /drift/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

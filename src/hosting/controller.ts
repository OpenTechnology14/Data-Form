/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { randomUUID } from 'node:crypto';
import { FileHostJournal, safeId } from './journal.js';
import type { HostAction, HostControllerOptions, HostOperation, HostUpdatePlan, ManagementSecurityContext } from './types.js';

export const isPinnedImage = (value: string): boolean => /^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[a-f0-9]{64}$/.test(value);
const finished = (state: HostOperation['state']) => ['succeeded', 'rolled_back', 'failed'].includes(state);
/** A durable, host-local executor. It is not a remote shell or an unattended update scheduler. */
export class HostUpdateController {
  readonly journal: FileHostJournal;
  private readonly timeoutMs: number;
  private readonly ttlMs: number;
  constructor(private readonly options: HostControllerOptions) {
    this.journal = new FileHostJournal(options.journalRoot);
    this.timeoutMs = options.timeoutMs ?? 120_000;
    this.ttlMs = options.planTtlMs ?? 300_000;
    if (!Number.isInteger(this.timeoutMs) || this.timeoutMs < 1 || this.timeoutMs > 900_000
      || !Number.isInteger(this.ttlMs) || this.ttlMs < 1 || this.ttlMs > 3_600_000) throw new Error('Invalid host executor limits');
  }
  private async access(action: HostAction, hostId: string, image?: string): Promise<ManagementSecurityContext> {
    if (!safeId(hostId) || hostId.startsWith('recovery_')) throw new Error('Host access denied');
    let context: ManagementSecurityContext | null;
    try { context = await this.options.authorize(); } catch { throw new Error('Host access denied'); }
    const target = context?.targets.find(value => value.hostId === hostId);
    if (!context || context.moduleId !== 'AR-NETSEC-01' || !context.revision || !context.principalId
      || !context.allowedActions.includes(action) || !target || (image && (!isPinnedImage(image) || !target.imageDigests.includes(image)))) throw new Error('Host access denied');
    return context;
  }
  private signal(parent?: AbortSignal): AbortSignal {
    const timeout = AbortSignal.timeout(this.timeoutMs);
    return parent ? AbortSignal.any([parent, timeout]) : timeout;
  }
  async plan(hostId: string, targetImage: string, cancellation?: AbortSignal): Promise<HostUpdatePlan> {
    const context = await this.access('host:update', hostId, targetImage);
    const signal = this.signal(cancellation); signal.throwIfAborted();
    try {
      const current = await this.options.driver.status(hostId, signal);
      const preflight = await this.options.driver.preflight(hostId, targetImage, signal);
      signal.throwIfAborted();
      if (!preflight.ready || !isPinnedImage(current.image) || !current.configRevision) throw new Error('Unavailable');
      const plan: HostUpdatePlan = {
        id: randomUUID(), principalId: context.principalId, securityRevision: context.revision,
        hostId, previousImage: current.image, targetImage, configRevision: current.configRevision,
        rollbackCompatible: preflight.rollbackCompatible,
        createdAt: new Date().toISOString(), expiresAt: new Date(Date.now() + this.ttlMs).toISOString(),
      };
      await this.journal.write('plans', plan); return plan;
    } catch { throw new Error('Host update plan unavailable'); }
  }
  private async approved(plan: HostUpdatePlan, operationId: string, proof: string, action: 'update' | 'rollback') {
    const context = await this.access(action === 'update' ? 'host:update' : 'host:rollback', plan.hostId,
      action === 'update' ? plan.targetImage : plan.previousImage);
    if (context.principalId !== plan.principalId || context.revision !== plan.securityRevision
      || !proof || proof.length > 4096 || (action === 'update' && Date.parse(plan.expiresAt) <= Date.now())) throw new Error('Host approval denied');
    let accepted = false;
    try { accepted = await this.options.approve({ plan: structuredClone(plan), operationId, principalId: context.principalId, action, proof }); } catch { /* Do not expose approval-service diagnostics. */ }
    if (accepted !== true) throw new Error('Host approval denied');
    return context;
  }
  async execute(planId: string, operationId: string, proof: string, cancellation?: AbortSignal): Promise<HostOperation> {
    if (!safeId(operationId)) throw new Error('Invalid operation identity');
    const plan = await this.journal.read('plans', planId);
    if (!plan) throw new Error('Host plan unavailable');
    const context = await this.access('host:update', plan.hostId, plan.targetImage);
    if (context.principalId !== plan.principalId) throw new Error('Host access denied');
    const previous = await this.journal.read('operations', operationId);
    if (previous) {
      if (previous.planId !== plan.id || previous.principalId !== context.principalId || previous.hostId !== plan.hostId) throw new Error('Operation identity conflict');
      return previous; // Exact replay never executes a host action twice, including interrupted work.
    }
    await this.approved(plan, operationId, proof, 'update');
    try { await this.journal.lock(plan.hostId, operationId); }
    catch { throw new Error('Host is busy or requires recovery'); }
    let operation: HostOperation = { id: operationId, planId, principalId: context.principalId, hostId: plan.hostId, state: 'preflight', updatedAt: new Date().toISOString() };
    let startedApply = false;
    let retainLock = false;
    const signal = this.signal(cancellation);
    const save = async (state: HostOperation['state'], reason?: HostOperation['reason']) => {
      operation = { ...operation, state, updatedAt: new Date().toISOString(), ...(reason ? { reason } : {}) };
      await this.journal.write('operations', operation);
    };
    try {
      await this.journal.createOperation(operation);
    } catch {
      await this.journal.unlock(plan.hostId, operationId);
      throw new Error('Operation identity conflict');
    }
    try {
      signal.throwIfAborted();
      const actual = await this.options.driver.status(plan.hostId, signal);
      if (actual.image !== plan.previousImage || actual.configRevision !== plan.configRevision) throw new Error('Stale plan');
      const preflight = await this.options.driver.preflight(plan.hostId, plan.targetImage, signal);
      if (!preflight.ready || preflight.rollbackCompatible !== plan.rollbackCompatible) throw new Error('Preflight changed');
      await save('backing_up');
      const backupId = await this.options.driver.backup(plan.hostId, signal);
      if (!safeId(backupId)) throw new Error('Invalid backup identity');
      operation = { ...operation, backupId };
      await this.approved(plan, operationId, proof, 'update'); // Recheck after possibly slow preflight/backup.
      signal.throwIfAborted();
      await save('applying'); startedApply = true;
      await this.options.driver.apply(plan.hostId, plan.targetImage, signal);
      signal.throwIfAborted(); await save('checking');
      const after = await this.options.driver.status(plan.hostId, signal);
      if (after.image !== plan.targetImage || after.configRevision !== plan.configRevision
        || !await this.options.driver.health(plan.hostId, signal)) throw new Error('Health check failed');
      await save('succeeded');
    } catch {
      if (startedApply) {
        // A failed/aborted apply may have side effects. Never unlock and blindly retry it.
        retainLock = true;
        await save('needs_recovery', 'recovery_required');
        if (plan.rollbackCompatible && operation.backupId && !signal.aborted) {
          try {
            await this.approved(plan, operationId, proof, 'rollback');
            await save('rolling_back');
            await this.options.driver.rollback(plan.hostId, plan.previousImage, operation.backupId, signal);
            const recovered = await this.options.driver.status(plan.hostId, signal);
            if (recovered.image !== plan.previousImage || !await this.options.driver.health(plan.hostId, signal)) throw new Error('Recovery failed');
            await save('rolled_back'); retainLock = false;
          } catch { await save('needs_recovery', 'recovery_required'); }
        }
      } else await save('failed', signal.aborted ? 'cancelled' : 'update_unavailable');
    } finally {
      if (!retainLock) await this.journal.unlock(plan.hostId, operationId);
      else await this.journal.hold(plan.hostId, operationId);
    }
    return operation;
  }
  async status(operationId: string): Promise<HostOperation | null> {
    const operation = await this.journal.read('operations', operationId);
    if (!operation) return null;
    const context = await this.access('host:read', operation.hostId);
    if (context.principalId !== operation.principalId) throw new Error('Host access denied');
    return operation;
  }
  /** Explicit recovery after a process restart. No automatic lock stealing or apply replay. */
  async recover(operationId: string, proof: string, cancellation?: AbortSignal): Promise<HostOperation> {
    const operation = await this.journal.read('operations', operationId);
    if (!operation) throw new Error('Operation unavailable');
    const plan = await this.journal.read('plans', operation.planId);
    if (!plan) throw new Error('Host plan unavailable');
    await this.approved(plan, operationId, proof, 'rollback');
    if (finished(operation.state)) return operation;
    if (!plan.rollbackCompatible || !operation.backupId || await this.journal.lockOwner(plan.hostId) !== operationId || await this.journal.ownerActive(plan.hostId)) throw new Error('Recovery requires operator intervention');
    // Separate recovery lock prevents concurrent recover calls using the same held host lock.
    const recoveryLock = `recovery_${plan.hostId}`;
    try { await this.journal.lock(recoveryLock, operationId); } catch { throw new Error('Recovery already active'); }
    const signal = this.signal(cancellation);
    let result: HostOperation = { ...operation, state: 'rolling_back', updatedAt: new Date().toISOString() };
    try {
      await this.journal.write('operations', result);
      signal.throwIfAborted();
      await this.options.driver.rollback(plan.hostId, plan.previousImage, operation.backupId, signal);
      const actual = await this.options.driver.status(plan.hostId, signal);
      if (actual.image !== plan.previousImage || actual.configRevision !== plan.configRevision
        || !await this.options.driver.health(plan.hostId, signal)) throw new Error('Recovery failed');
      result = { ...result, state: 'rolled_back', updatedAt: new Date().toISOString() };
      await this.journal.write('operations', result);
      await this.journal.unlock(plan.hostId, operationId);
    } catch {
      result = { ...result, state: 'needs_recovery', reason: 'recovery_required', updatedAt: new Date().toISOString() };
      await this.journal.write('operations', result);
    } finally { await this.journal.unlock(recoveryLock, operationId); }
    return result;
  }
}

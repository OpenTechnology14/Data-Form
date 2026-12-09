/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
import { fields, values, workspace, validateValues, type Workspace, type Form } from './model.js';
import { Accounts, type Principal } from './security/accounts.js';
import { CentralSecurityPolicy, sha256, equalSecret, type SecurityPolicy } from './security/policy.js';
import type { DocumentStore, StoredDocument } from './storage/contracts.js';
import type { ProjectReadScope, ProjectReadToolName } from './types.js';
export const change = z.discriminatedUnion('action', [
  z.object({ action: z.literal('create_form'), title: z.string().trim().min(1).max(160), fields }).strict(),
  z.object({ action: z.literal('edit_form'), formId: z.string().uuid(), title: z.string().trim().min(1).max(160).optional(), fields: fields.optional() }).strict(),
  z.object({ action: z.enum(['publish_form', 'unpublish_form']), formId: z.string().uuid() }).strict(),
  z.object({ action: z.literal('create_record'), formId: z.string().uuid().optional(), title: z.string().min(1).max(160), values }).strict(),
]);
type Change = z.infer<typeof change>;
interface Plan { id: string; actorId: string; revision: string; policyDigest: string; change: Change; entityId: string; expiresAt: number; confirmationHash: string }
export class AccessDenied extends Error { constructor() { super('Access denied or authentication unavailable.'); } }
export class DataFormService {
  private readonly plans = new Map<string, Plan>();
  constructor(readonly accounts: Accounts, readonly policy: CentralSecurityPolicy,
    private readonly storeFor: (principal: Principal) => Promise<DocumentStore<Workspace>>,
    private readonly publicStore: (() => Promise<DocumentStore<Workspace>>) | undefined = undefined) {}
  async identity(token: string) {
    const p = await this.accounts.authenticate(token); const policy = await this.policy.read();
    if (p.workspaceId !== policy.workspaceId) throw new AccessDenied();
    return { principal: p, policy };
  }
  private allow(principal: Principal, action: string) {
    if (action === 'read') return;
    if (principal.role === 'admin') return;
    if (principal.role === 'editor' && ['create_form', 'edit_form', 'create_record'].includes(action)) return;
    throw new AccessDenied();
  }
  private async read(store: DocumentStore<Workspace>, policy: SecurityPolicy): Promise<StoredDocument<Workspace>> {
    const state = await store.read();
    if (!state || state.data.id !== policy.workspaceId) throw new AccessDenied();
    return { ...state, data: workspace.parse(state.data) };
  }
  async state(token: string) {
    const { principal, policy } = await this.identity(token);
    return this.read(await this.storeFor(principal), policy);
  }
  async readScope(token: string): Promise<ProjectReadScope> {
    const { principal, policy } = await this.identity(token);
    return { userId: principal.id, orgId: policy.workspaceId, projectId: policy.workspaceId,
      role: principal.role === 'editor' ? 'member' : principal.role };
  }
  async readTool(token: string, name: ProjectReadToolName, args: Readonly<Record<string, unknown>>) {
    const { data } = await this.state(token);
    if (args.projectName && args.projectName !== data.name) return JSON.stringify({ items: [], message: 'No matching project.' });
    const items = data.items.filter(i =>
      (!args.status || i.status === args.status) && (!args.priority || i.priority === args.priority) &&
      (!args.assignee || i.assignee === args.assignee) &&
      (!args.queueName || data.forms.find(f => f.id === i.formId)?.title === args.queueName) &&
      (!args.titleContains || i.title.toLowerCase().includes(String(args.titleContains).toLowerCase())) &&
      (!args.overdue || (i.dueDate && i.dueDate < new Date().toISOString().slice(0, 10) && i.status !== 'done')));
    if (name === 'get_project_summary') return JSON.stringify({ id: data.id, name: data.name, totalItems: data.items.length, forms: data.forms.length,
      byStatus: Object.fromEntries(['todo', 'in_progress', 'in_review', 'done'].map(s => [s, data.items.filter(i => i.status === s).length])) });
    if (name === 'summarize_activity') return JSON.stringify({ items: items.filter(i => {
      const dates = [i.createdAt.slice(0, 10), i.resolvedAt?.slice(0, 10)];
      return dates.some(d => d && d >= String(args.fromDate) && (!args.toDate || d <= String(args.toDate)));
    }).slice(0, 100) });
    return JSON.stringify({ items: items.slice(0, typeof args.limit === 'number' ? args.limit : 100), total: items.length });
  }
  async preview(token: string, input: unknown) {
    const changeInput = change.parse(input);
    const { principal, policy } = await this.identity(token); this.allow(principal, changeInput.action);
    if (changeInput.action === 'publish_form' && (!policy.publicForms || !this.publicStore)) throw new Error('Public forms disabled by central policy.');
    const current = await this.read(await this.storeFor(principal), policy);
    if ('formId' in changeInput && changeInput.formId && !current.data.forms.some(f => f.id === changeInput.formId)) throw new Error('Form unavailable.');
    if (changeInput.action === 'edit_form' && current.data.forms.some(f => f.id === changeInput.formId && f.published) && principal.role !== 'admin') throw new AccessDenied();
    if (changeInput.action === 'create_record' && changeInput.formId) {
      const selected = current.data.forms.find(f => f.id === changeInput.formId);
      if (!selected) throw new Error('Form unavailable.'); validateValues(selected, changeInput.values);
    }
    // Previews are bounded, short-lived and never execute on restart.
    for (const [key, value] of this.plans) if (value.expiresAt < Date.now()) this.plans.delete(key);
    if (this.plans.size >= 1000) throw new Error('Preview capacity reached; retry later.');
    const id = randomUUID(); const entityId = changeInput.action === 'create_record' || changeInput.action === 'create_form' ? randomUUID() : changeInput.formId;
    const expiresAt = Date.now() + 5 * 60_000;
    const policyDigest = sha256(JSON.stringify(policy));
    const confirmationHash = sha256(JSON.stringify({ id, actorId: principal.id, revision: current.revision, change: changeInput, policyDigest, entityId, expiresAt }));
    this.plans.set(id, { id, actorId: principal.id, revision: current.revision, change: changeInput, policyDigest, entityId, expiresAt, confirmationHash });
    return { previewId: id, confirmationHash, action: changeInput.action, entityId, expiresAt: new Date(expiresAt).toISOString(),
      currentRevision: current.revision, proposed: changeInput, requiresConfirmation: true };
  }
  async apply(token: string, previewId: string, operationId: string, confirmationHash: string) {
    z.string().uuid().parse(previewId); z.string().uuid().parse(operationId); z.string().length(64).parse(confirmationHash);
    const { principal, policy } = await this.identity(token);
    const store = await this.storeFor(principal); const current = await this.read(store, policy);
    const requestHash = sha256(JSON.stringify({ previewId, confirmationHash }));
    const previous = current.data.operations.find(o => o.id === operationId);
    if (previous) {
      if (previous.actorId !== principal.id || !equalSecret(previous.requestHash, requestHash)) throw new AccessDenied();
      return { entityId: previous.resultId, replay: true };
    }
    const plan = this.plans.get(previewId);
    if (!plan || plan.actorId !== principal.id || plan.expiresAt < Date.now() || !equalSecret(plan.confirmationHash, confirmationHash)
      || plan.policyDigest !== sha256(JSON.stringify(policy))) throw new Error('Preview expired or confirmation mismatch.');
    this.allow(principal, plan.change.action);
    if (plan.revision !== current.revision) throw new Error('Workspace changed; request a new preview.');
    if (plan.change.action === 'publish_form' && !policy.publicForms) throw new AccessDenied();
    const data = structuredClone(current.data); const now = new Date().toISOString();
    const c = plan.change;
    if (c.action === 'edit_form' && data.forms.some(f => f.id === c.formId && f.published) && principal.role !== 'admin') throw new AccessDenied();
    if (c.action === 'create_form') data.forms.push({ id: plan.entityId, title: c.title, fields: c.fields, published: false, createdAt: now, updatedAt: now });
    else if (c.action === 'create_record') {
      let checked = c.values;
      if (c.formId) { const f = data.forms.find(f => f.id === c.formId); if (!f) throw new Error('Form unavailable.'); checked = validateValues(f, c.values); }
      data.items.push({ id: plan.entityId, projectId: data.id, formId: c.formId, title: c.title, values: checked,
        status: 'todo', priority: 'medium', assignee: '', dueDate: '', createdAt: now, source: 'authenticated' });
    } else {
      const f = data.forms.find(f => f.id === c.formId); if (!f) throw new Error('Form unavailable.');
      if (c.action === 'edit_form') { if (c.title) f.title = c.title; if (c.fields) f.fields = c.fields; }
      else f.published = c.action === 'publish_form';
      f.updatedAt = now;
    }
    data.operations.push({ id: operationId, actorId: principal.id, requestHash, resultId: plan.entityId });
    data.audit.push({ at: now, actorId: principal.id, action: c.action, entityId: plan.entityId });
    await store.compareAndSwap(current.revision, workspace.parse(data));
    this.plans.delete(previewId);
    return { entityId: plan.entityId, replay: false };
  }
  private async publicState() {
    const policy = await this.policy.read();
    if (!policy.publicForms || !this.publicStore) throw new AccessDenied();
    const store = await this.publicStore(); return { policy, store, state: await this.read(store, policy) };
  }
  async publicForm(formId: string): Promise<Form> {
    z.string().uuid().parse(formId);
    const { state } = await this.publicState(); const selected = state.data.forms.find(f => f.id === formId && f.published);
    if (!selected) throw new Error('Form unavailable.'); return selected;
  }
  async submit(formId: string, input: unknown, requestId: string = randomUUID()) {
    z.string().uuid().parse(requestId);
    z.string().uuid().parse(formId);
    const { store, state } = await this.publicState(); const f = state.data.forms.find(f => f.id === formId && f.published);
    if (!f) throw new Error('Form unavailable.');
    const checked = validateValues(f, input);
    const publicActor = '00000000-0000-4000-8000-000000000000';
    const requestHash = sha256(JSON.stringify({ formId, values: Object.entries(checked).sort(([a], [b]) => a.localeCompare(b)) }));
    const prior = state.data.operations.find(o => o.id === requestId);
    if (prior) {
      if (prior.actorId !== publicActor || prior.requestHash !== requestHash) throw new Error('Submission request conflict.');
      return { submissionId: prior.resultId };
    }
    const entityId = randomUUID(); const now = new Date().toISOString();
    const data = structuredClone(state.data);
    data.items.push({ id: entityId, projectId: data.id, formId, title: f.title, values: checked,
      status: 'todo', priority: 'medium', assignee: '', dueDate: '', createdAt: now, source: 'public_form' });
    data.operations.push({ id: requestId, actorId: publicActor, requestHash, resultId: entityId });
    data.audit.push({ at: now, actorId: 'public', action: 'form_submission', entityId });
    await store.compareAndSwap(state.revision, workspace.parse(data)); return { submissionId: entityId };
  }
}

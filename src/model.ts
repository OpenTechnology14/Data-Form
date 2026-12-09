/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { z } from 'zod';
import { randomUUID } from 'node:crypto';
export const id = z.string().uuid();
export const field = z.object({
  id: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,39}$/).refine(x => !['constructor','prototype'].includes(x), 'Reserved field ID'), label: z.string().trim().min(1).max(120),
  type: z.enum(['text', 'number', 'checkbox', 'select', 'date']), required: z.boolean().default(false),
  options: z.array(z.string().min(1).max(100)).max(30).optional(),
}).strict().refine(x => x.type !== 'select' || (x.options && x.options.length > 0), 'Select options required');
export const fields = z.array(field).min(1).max(30).refine(xs => new Set(xs.map(x => x.id)).size === xs.length, 'Duplicate field IDs');
export const form = z.object({ id, title: z.string().trim().min(1).max(160), fields,
  published: z.boolean(), createdAt: z.string().datetime(), updatedAt: z.string().datetime() }).strict();
export const values = z.record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,39}$/).refine(x => !['constructor','prototype'].includes(x)), z.union([z.string().max(4000), z.number().finite(), z.boolean(), z.null()]));
export const item = z.object({ id, projectId: id, formId: id.optional(), title: z.string().max(160), values,
  status: z.enum(['todo', 'in_progress', 'in_review', 'done']).default('todo'),
  priority: z.enum(['low', 'medium', 'high', 'urgent']).default('medium'), assignee: z.string().max(160).default(''),
  dueDate: z.string().max(10).default(''), createdAt: z.string().datetime(), resolvedAt: z.string().datetime().optional(),
  source: z.enum(['public_form', 'authenticated']) }).strict();
const operation = z.object({ id: z.string().uuid(), actorId: id, requestHash: z.string().length(64), resultId: id }).strict();
const audit = z.object({ at: z.string().datetime(), actorId: z.string().max(50), action: z.string().max(60), entityId: id }).strict();
export const workspace = z.object({ schemaVersion: z.literal(1), id, name: z.string().min(1).max(160),
  forms: z.array(form).max(100), items: z.array(item).max(10000),
  operations: z.array(operation).max(10000), audit: z.array(audit).max(20000) }).strict();
export type Workspace = z.infer<typeof workspace>;
export type Form = z.infer<typeof form>;
export function emptyWorkspace(workspaceId: string, name: string): Workspace {
  return workspace.parse({ schemaVersion: 1, id: workspaceId, name, forms: [], items: [], operations: [], audit: [] });
}
export function validateValues(schema: Form, supplied: unknown): z.infer<typeof values> {
  const result = values.parse(supplied);
  if (Object.keys(result).some(key => !schema.fields.some(f => f.id === key))) throw new Error('Unknown form field.');
  for (const f of schema.fields) {
    const v = result[f.id]; const absent = v === undefined || v === null || v === '';
    if (absent) { if (f.required) throw new Error('Required field missing.'); continue; }
    if (f.type === 'checkbox' ? typeof v !== 'boolean' : f.type === 'number' ? typeof v !== 'number' : typeof v !== 'string') throw new Error('Field type mismatch.');
    if (f.type === 'checkbox' && f.required && v !== true) throw new Error('Required checkbox must be accepted.');
    if (f.type === 'select' && !f.options?.includes(String(v))) throw new Error('Invalid selection.');
    if (f.type === 'date' && (!/^\d{4}-\d{2}-\d{2}$/.test(String(v)) || !Number.isFinite(Date.parse(String(v))) || new Date(String(v)).toISOString().slice(0, 10) !== v)) throw new Error('Invalid date.');
  }
  return result;
}
export const newId = randomUUID;

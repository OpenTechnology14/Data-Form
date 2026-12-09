/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { constants } from 'node:fs';
import { open as openFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { privateDirectory } from './storage/local.js';
import { sha256 } from './security/policy.js';
export const authProposal = z.object({
  summary: z.string().min(10).max(1000), sourceProposal: z.string().min(1).max(120),
  requirements: z.array(z.string().min(1).max(1000)).min(1).max(30),
  files: z.array(z.object({ path: z.string().max(240).refine(p => !p.startsWith('/') && !p.includes('\\') && p.split('/').every(x => x && x !== '.' && x !== '..')),
    content: z.string().min(1).max(64000) }).strict()).min(1).max(20),
  tests: z.array(z.string().min(1).max(2000)).min(1).max(30),
  rollout: z.string().min(10).max(4000), rollback: z.string().min(10).max(4000),
}).strict().refine(p => new Set(p.files.map(f => f.path)).size === p.files.length, 'Duplicate proposal paths');
export class ReportingOutbox {
  constructor(private readonly directory: string) {}
  async write(actorId: string, workspaceId: string, input: unknown) {
    const proposal = authProposal.parse(input);
    const text = JSON.stringify(proposal);
    if (Buffer.byteLength(text) > 256000 || /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|gh[pousr]_[a-zA-Z0-9]{20,}/.test(text)) throw new Error('Proposal exceeds limits or contains a detected credential.');
    const directory = await privateDirectory(this.directory);
    const id = randomUUID();
    const envelope = { schemaVersion: 1, kind: 'auth_proposal_draft', id, actorId, workspaceId,
      sourceStage: 'proposal', decisionClass: 'technical', status: 'draft', execution: 'not_run',
      securityModule: 'AR-NETSEC-01', createdAt: new Date().toISOString(), proposal };
    const serialized = JSON.stringify(envelope, null, 2) + '\n';
    const file = await openFile(join(directory, `${id}.json`), constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o600);
    try { await file.writeFile(serialized); await file.sync(); } finally { await file.close(); }
    return { id, sha256: sha256(serialized), status: 'draft', execution: 'not_run',
      next: 'Import this immutable draft through Agent Reporting intake; no code is executed or approved.' };
  }
}

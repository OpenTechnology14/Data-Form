/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { readFile, lstat } from 'node:fs/promises';
import { createHash, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';
export const moduleId = 'AR-NETSEC-01' as const;
export const requiredControls = ['authenticate-management', 'scope-workspace', 'verify-central-reference', 'confirm-writes', 'audit-writes', 'restrict-public-intake', 'authorize-host-updates'] as const;
const imageDigest = z.string().regex(/^[a-z0-9][a-z0-9./:_-]*@sha256:[a-f0-9]{64}$/);
export const securityPolicy = z.object({
  moduleId: z.literal(moduleId), revision: z.literal('1.0'),
  requiredControls: z.array(z.string()).refine(value => JSON.stringify(value) === JSON.stringify(requiredControls), 'Required controls cannot be disabled'), workspaceId: z.string().uuid(),
  publicOrigin: z.string().url().refine(value => {
    const url = new URL(value);
    return !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash &&
      (url.protocol === 'https:' || (url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)));
  }, 'HTTPS required except loopback'),
  publicForms: z.boolean(), maxSubmissionsPerMinute: z.number().int().min(1).max(60),
  hostTargets: z.array(z.object({ hostId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,59}$/).refine(x => !x.startsWith('recovery_')), imageDigests: z.array(imageDigest).min(1).max(30) }).strict()).max(30).refine(targets => new Set(targets.map(t => t.hostId)).size === targets.length, 'Duplicate host targets'),
}).strict();
export type SecurityPolicy = z.infer<typeof securityPolicy>;
export function sha256(text: string): string { return createHash('sha256').update(text).digest('hex'); }
export function equalSecret(left: string, right: string) {
  const a = createHash('sha256').update(left).digest(), b = createHash('sha256').update(right).digest();
  return timingSafeEqual(a, b);
}
export class CentralSecurityPolicy {
  constructor(private readonly file: string, private readonly expectedSha256: string) {
    if (!/^[a-f0-9]{64}$/.test(expectedSha256)) throw new Error('Pinned central security policy digest required.');
  }
  async read(): Promise<SecurityPolicy> {
    const stat = await lstat(this.file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 64 * 1024 || (stat.mode & 0o022)) throw new Error('Unsafe central security policy file.');
    const text = await readFile(this.file, 'utf8');
    if (!equalSecret(sha256(text), this.expectedSha256)) throw new Error('Central security policy digest mismatch.');
    return securityPolicy.parse(JSON.parse(text) as unknown);
  }
}

/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { LocalDocumentStore } from '../storage/local.js';
import { sha256, equalSecret } from './policy.js';
export const account = z.object({ id: z.string().uuid(), name: z.string().min(1).max(120),
  workspaceId: z.string().uuid(), role: z.enum(['admin', 'editor', 'viewer']), tokenHash: z.string().length(64),
  revoked: z.boolean(), githubLogin: z.string().max(100).optional(), githubTokenFile: z.string().max(4096).optional() }).strict();
const accounts = z.object({ accounts: z.array(account).max(1000), audit: z.array(z.object({ at: z.string().datetime(), action: z.enum(['account_created', 'account_revoked', 'github_mapping']), accountId: z.string().uuid(), actor: z.literal('os-owner') }).strict()).max(10000).default([]) }).strict();
export const validateAccounts = (value: unknown) => accounts.parse(value);
export type Principal = Omit<z.infer<typeof account>, 'tokenHash'>;
export class AuthenticationRequired extends Error { constructor() { super('Authentication required.'); } }
export class Accounts {
  constructor(private readonly store: LocalDocumentStore<z.infer<typeof accounts>>) {}
  static async create(directory: string) { return new Accounts(await LocalDocumentStore.create(directory, value => accounts.parse(value))); }
  async authenticate(token: string): Promise<Principal> {
    if (token.length < 32 || token.length > 512) throw new AuthenticationRequired();
    const state = await this.store.read();
    const match = state?.data.accounts.find(a => !a.revoked && equalSecret(a.tokenHash, sha256(token)));
    if (!match) throw new AuthenticationRequired();
    const { tokenHash: _, ...principal } = match; return principal;
  }
  async add(input: Omit<z.infer<typeof account>, 'id' | 'tokenHash' | 'revoked'>) {
    const token = randomBytes(32).toString('base64url');
    const created = account.parse({ ...input, id: randomUUID(), tokenHash: sha256(token), revoked: false });
    const state = await this.store.read();
    await this.store.compareAndSwap(state?.revision ?? null, { accounts: [...(state?.data.accounts ?? []), created], audit: [...(state?.data.audit ?? []), { at: new Date().toISOString(), action: 'account_created', accountId: created.id, actor: 'os-owner' }] });
    return { id: created.id, token };
  }
  async mapGithub(id: string, login: string, tokenFile: string) {
    const state = await this.store.read(); if (!state) throw new Error('Account unavailable.');
    const selected = state.data.accounts.find(a => a.id === id && !a.revoked); if (!selected) throw new Error('Account unavailable.');
    const updated = account.parse({ ...selected, githubLogin: login, githubTokenFile: tokenFile });
    await this.store.compareAndSwap(state.revision, { accounts: state.data.accounts.map(a => a.id === id ? updated : a),
      audit: [...state.data.audit, { at: new Date().toISOString(), action: 'github_mapping', accountId: id, actor: 'os-owner' }] });
  }
  async revoke(id: string) {
    const state = await this.store.read(); if (!state) throw new Error('Account unavailable.');
    const target = state.data.accounts.find(a => a.id === id && !a.revoked);
    if (!target) return;
    if (target.role === 'admin' && state.data.accounts.filter(a => !a.revoked && a.role === 'admin').length < 2) throw new Error('Cannot revoke last administrator.');
    await this.store.compareAndSwap(state.revision, { accounts: state.data.accounts.map(a => a.id === id ? { ...a, revoked: true } : a), audit: [...state.data.audit, { at: new Date().toISOString(), action: 'account_revoked', accountId: id, actor: 'os-owner' }] });
  }
}

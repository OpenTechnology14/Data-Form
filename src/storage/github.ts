/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { DocumentStore, StoredDocument, StoreConflict } from './contracts.js';

export interface GitHubDocumentStoreOptions<T> {
  owner: string;
  repo: string;
  path: string;
  branch: string;
  expectedLogin: string;
  /** Private workspace repositories are required unless trusted host configuration explicitly opts in. */
  allowPublicRepository?: boolean;
  /** Trusted host credential resolver. Never accept a token through an MCP argument. */
  token: () => Promise<string>;
  validate: (input: unknown) => T;
  fetch?: typeof globalThis.fetch;
  /** Override is restricted to loopback and requires an injected test transport. */
  apiBase?: string;
  timeoutMs?: number;
  maxDocumentBytes?: number;
}

/** Deliberately omits upstream response text, token, URL and exception cause. */
export class GitHubStoreError extends Error {
  constructor() { super('GitHub workspace unavailable or access denied.'); this.name = 'GitHubStoreError'; }
}

const loginPattern = /^[a-z\d](?:[a-z\d-]{0,37}[a-z\d])?$/i;
const namePattern = /^[a-z\d_.-]{1,100}$/i;
const shaPattern = /^(?:[a-f\d]{40}|[a-f\d]{64})$/i;
const isObject = (value: unknown): value is Record<string, unknown> =>
  !!value && typeof value === 'object' && !Array.isArray(value);
const segment = (value: string) => namePattern.test(value) && value !== '.' && value !== '..';

/** One trusted repository/file configuration and one GitHub user identity per adapter. */
export class GitHubDocumentStore<T> implements DocumentStore<T> {
  readonly #options: Readonly<GitHubDocumentStoreOptions<T>>;
  readonly #fetch: typeof globalThis.fetch;
  readonly #base: string;
  readonly #repoPath: string;
  readonly #contentsPath: string;
  readonly #timeout: number;
  readonly #maxBytes: number;

  constructor(options: GitHubDocumentStoreOptions<T>) {
    if (!loginPattern.test(options.owner) || !loginPattern.test(options.expectedLogin)
      || !segment(options.repo) || options.path.length > 500 || options.branch.length > 200
      || !options.path.split('/').every(segment) || !options.branch.split('/').every(segment)
      || options.branch.includes('..') || options.branch.endsWith('.lock')
      || (options.allowPublicRepository !== undefined && typeof options.allowPublicRepository !== 'boolean')
      || typeof options.token !== 'function' || typeof options.validate !== 'function') throw new GitHubStoreError();
    let base: URL;
    try { base = new URL(options.apiBase ?? 'https://api.github.com'); } catch { throw new GitHubStoreError(); }
    const normalOrigin = base.origin === 'https://api.github.com';
    const testOrigin = !!options.fetch && ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)
      && ['http:', 'https:'].includes(base.protocol);
    if ((!normalOrigin && !testOrigin) || base.username || base.password || base.pathname !== '/'
      || base.search || base.hash) throw new GitHubStoreError();
    const timeout = options.timeoutMs ?? 10_000;
    const maximum = options.maxDocumentBytes ?? 1_048_576;
    if (!Number.isInteger(timeout) || timeout < 1 || timeout > 60_000
      || !Number.isInteger(maximum) || maximum < 1 || maximum > 4_194_304) throw new GitHubStoreError();
    this.#options = Object.freeze({ ...options });
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#base = base.origin;
    this.#timeout = timeout;
    this.#maxBytes = maximum;
    this.#repoPath = `/repos/${encodeURIComponent(options.owner)}/${encodeURIComponent(options.repo)}`;
    this.#contentsPath = `${this.#repoPath}/contents/${options.path.split('/').map(encodeURIComponent).join('/')}`;
  }

  async #request(path: string, token: string, method: 'GET' | 'PUT' = 'GET', body?: string,
    allowNotFound = false, maxBytes = 32_768): Promise<unknown | null> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.#timeout);
    try {
      const response = await this.#fetch(`${this.#base}${path}`, {
        method, signal: controller.signal, redirect: 'error', cache: 'no-store',
        headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json', 'X-GitHub-Api-Version': '2026-03-10',
          'User-Agent': 'data-form-mcp' },
        ...(body === undefined ? {} : { body }),
      });
      if (method === 'PUT' && [409, 422].includes(response.status)) throw new StoreConflict();
      if (allowNotFound && response.status === 404) { await response.body?.cancel(); return null; }
      if (![200, 201].includes(response.status) || (method === 'GET' && response.status !== 200)) {
        await response.body?.cancel(); throw new GitHubStoreError();
      }
      const advertised = response.headers.get('content-length');
      if (advertised !== null && (!/^\d+$/.test(advertised) || Number(advertised) > maxBytes)) throw new GitHubStoreError();
      if (!response.body) throw new GitHubStoreError();
      const reader = response.body.getReader();
      let size = 0;
      const chunks: Uint8Array[] = [];
      try {
        while (true) {
          const next = await reader.read();
          if (next.done) break;
          size += next.value.byteLength;
          if (size > maxBytes) throw new GitHubStoreError();
          chunks.push(next.value);
        }
      } finally { await reader.cancel().catch(() => undefined); }
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
    } catch (error) {
      if (error instanceof StoreConflict) throw error;
      throw new GitHubStoreError();
    } finally { clearTimeout(timeout); controller.abort(); }
  }

  async #credential(): Promise<string> {
    try {
      const token = await this.#options.token();
      if (typeof token !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(token)) throw new GitHubStoreError();
      return token;
    } catch { throw new GitHubStoreError(); }
  }

  async #authorize(token: string, write: boolean): Promise<void> {
    const user = await this.#request('/user', token);
    if (!isObject(user) || typeof user.login !== 'string'
      || user.login.toLowerCase() !== this.#options.expectedLogin.toLowerCase()) throw new GitHubStoreError();
    const repo = await this.#request(this.#repoPath, token);
    if (!isObject(repo) || typeof repo.private !== 'boolean'
      || (repo.private !== true && this.#options.allowPublicRepository !== true)
      || !isObject(repo.permissions) || repo.permissions.pull !== true
      || (write && repo.permissions.push !== true)) throw new GitHubStoreError();
  }

  async read(): Promise<StoredDocument<T> | null> {
    const token = await this.#credential();
    await this.#authorize(token, false);
    const response = await this.#request(`${this.#contentsPath}?ref=${encodeURIComponent(this.#options.branch)}`,
      token, 'GET', undefined, true, Math.ceil(this.#maxBytes * 1.5) + 32_768);
    if (response === null) {
      // A repo revoked/deleted between checks must not masquerade as a missing file.
      await this.#authorize(token, false);
      return null;
    }
    try {
      if (!isObject(response) || response.type !== 'file' || response.encoding !== 'base64'
        || typeof response.content !== 'string' || typeof response.sha !== 'string'
        || !shaPattern.test(response.sha) || typeof response.size !== 'number'
        || !Number.isInteger(response.size) || response.size < 0 || response.size > this.#maxBytes) throw new GitHubStoreError();
      const encoded = response.content.replace(/[\r\n]/g, '');
      if (encoded.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) throw new GitHubStoreError();
      const buffer = Buffer.from(encoded, 'base64');
      if (buffer.length > this.#maxBytes || buffer.length !== response.size
        || buffer.toString('base64') !== encoded) throw new GitHubStoreError();
      const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer));
      return { data: this.#options.validate(parsed), revision: response.sha };
    } catch { throw new GitHubStoreError(); }
  }

  async compareAndSwap(expectedRevision: string | null, data: T): Promise<string> {
    if (expectedRevision !== null && !shaPattern.test(expectedRevision)) throw new GitHubStoreError();
    let content: string;
    try {
      const serialized = JSON.stringify(this.#options.validate(data));
      if (typeof serialized !== 'string') throw new GitHubStoreError();
      const buffer = Buffer.from(serialized, 'utf8');
      if (buffer.byteLength > this.#maxBytes) throw new GitHubStoreError();
      content = buffer.toString('base64');
    } catch { throw new GitHubStoreError(); }
    const token = await this.#credential();
    await this.#authorize(token, true);
    const response = await this.#request(this.#contentsPath, token, 'PUT', JSON.stringify({
      message: 'Update Data Form workspace', content, branch: this.#options.branch,
      ...(expectedRevision === null ? {} : { sha: expectedRevision }),
    }));
    if (!isObject(response) || !isObject(response.content) || typeof response.content.sha !== 'string'
      || !shaPattern.test(response.content.sha)) throw new GitHubStoreError();
    return response.content.sha;
  }
}

/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { constants } from 'node:fs';
import { open, mkdir, lstat, realpath, rename, unlink } from 'node:fs/promises';
import { resolve, join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { StoreConflict, type DocumentStore, type StoredDocument } from './contracts.js';
export const digest = (text: string) => createHash('sha256').update(text).digest('hex');
const noFollow = constants.O_NOFOLLOW ?? 0;
export async function privateDirectory(path: string): Promise<string> {
  const target = resolve(path); await mkdir(target, { recursive: true, mode: 0o700 });
  const stat = await lstat(target);
  if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o022)) throw new Error('Unsafe state directory.');
  if (typeof process.getuid === 'function' && stat.uid !== process.getuid()) throw new Error('State directory is not owned by the runtime user.');
  return realpath(target);
}
export class LocalDocumentStore<T> implements DocumentStore<T> {
  private constructor(private readonly directory: string, private readonly validate: (value: unknown) => T) {}
  static async create<T>(directory: string, validate: (value: unknown) => T) {
    return new LocalDocumentStore(await privateDirectory(directory), validate);
  }
  private async check() {
    if (await privateDirectory(this.directory) !== this.directory) throw new Error('State directory replaced.');
  }
  async read(): Promise<StoredDocument<T> | null> {
    await this.check();
    let file;
    try { file = await open(join(this.directory, 'state.json'), constants.O_RDONLY | noFollow); }
    catch (error) { if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null; throw new Error('State read unavailable.'); }
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.size > 8 * 1024 * 1024 || (stat.mode & 0o077)) throw new Error('Unsafe state file.');
      const text = await file.readFile('utf8');
      return { data: this.validate(JSON.parse(text) as unknown), revision: digest(text) };
    } finally { await file.close(); }
  }
  async compareAndSwap(expectedRevision: string | null, data: T): Promise<string> {
    await this.check();
    const lockPath = join(this.directory, 'state.lock');
    let lock;
    try { lock = await open(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | noFollow, 0o600); }
    catch { throw new StoreConflict(); }
    const temporary = join(this.directory, `state-${randomUUID()}.tmp`);
    try {
      const current = await this.read();
      if ((current?.revision ?? null) !== expectedRevision) throw new StoreConflict();
      const text = JSON.stringify(this.validate(data));
      if (Buffer.byteLength(text) > 8 * 1024 * 1024) throw new Error('Workspace storage limit reached.');
      const file = await open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | noFollow, 0o600);
      try { await file.writeFile(text); await file.sync(); } finally { await file.close(); }
      await rename(temporary, join(this.directory, 'state.json'));
      const dir = await open(this.directory, constants.O_RDONLY);
      try { await dir.sync(); } finally { await dir.close(); }
      return digest(text);
    } finally {
      await unlink(temporary).catch(() => undefined); await lock.close(); await unlink(lockPath);
    }
  }
}

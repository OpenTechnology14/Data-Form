/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { mkdir, lstat, rename, open, unlink, rmdir } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { HostOperation, HostUpdatePlan } from './types.js';

export const safeId = (value: string): boolean => /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}$/.test(value);
/** Private host-local state. Same-user malicious filesystem writers are outside this trust boundary. */
export class FileHostJournal {
  readonly root: string;
  constructor(root: string) { this.root = resolve(root); }
  async init(): Promise<void> {
    await mkdir(this.root, { recursive: true, mode: 0o700 });
    await this.directory(this.root);
    for (const part of ['plans', 'operations', 'locks']) {
      const path = join(this.root, part);
      await mkdir(path, { mode: 0o700 }).catch(error => { if (!exists(error)) throw error; });
      await this.directory(path);
    }
  }
  private async directory(path: string) {
    const entry = await lstat(path);
    if (!entry.isDirectory() || entry.isSymbolicLink() || (entry.mode & 0o077) !== 0) throw new Error('Unsafe host journal');
  }
  private path(kind: 'plans' | 'operations', id: string) {
    if (!safeId(id)) throw new Error('Invalid identity');
    return join(this.root, kind, `${id}.json`);
  }
  async read(kind: 'plans', id: string): Promise<HostUpdatePlan | null>;
  async read(kind: 'operations', id: string): Promise<HostOperation | null>;
  async read(kind: 'plans' | 'operations', id: string): Promise<HostUpdatePlan | HostOperation | null> {
    await this.init();
    let file;
    try { file = await open(this.path(kind, id), constants.O_RDONLY | constants.O_NOFOLLOW); }
    catch (error) { if (missing(error)) return null; throw error; }
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.size > 65536 || (stat.mode & 0o077) !== 0) throw new Error('Unsafe journal record');
      const value: unknown = JSON.parse(await file.readFile('utf8'));
      if (!value || typeof value !== 'object' || !('id' in value) || value.id !== id) throw new Error('Invalid journal record');
      // Records are created only by this controller in a private trusted directory.
      return value as HostUpdatePlan | HostOperation;
    } finally { await file.close(); }
  }
  async write(kind: 'plans' | 'operations', value: HostUpdatePlan | HostOperation): Promise<void> {
    await this.init();
    const path = this.path(kind, value.id);
    const temporary = `${path}.${randomUUID()}.tmp`;
    const file = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { await file.writeFile(JSON.stringify(value)); await file.sync(); }
    finally { await file.close(); }
    await rename(temporary, path);
    const directory = await open(join(this.root, kind), constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
  async createOperation(value: HostOperation): Promise<void> {
    await this.init();
    const file = await open(this.path('operations', value.id), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { await file.writeFile(JSON.stringify(value)); await file.sync(); } finally { await file.close(); }
    const directory = await open(join(this.root, 'operations'), constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
  async lock(hostId: string, operationId: string): Promise<void> {
    await this.init();
    if (!safeId(hostId) || !safeId(operationId)) throw new Error('Invalid identity');
    const path = join(this.root, 'locks', hostId);
    await mkdir(path, { mode: 0o700 }); // Existing lock is never stolen, including after a crash.
    await this.syncDirectory(join(this.root, 'locks'));
    const file = await open(join(path, 'owner'), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
    try { await file.writeFile(JSON.stringify({ operationId, pid: process.pid, active: true })); await file.sync(); } finally { await file.close(); }
    await this.syncDirectory(path);
  }
  async lockOwner(hostId: string): Promise<string | null> {
    if (!safeId(hostId)) throw new Error('Invalid identity');
    try {
      const directory = join(this.root, 'locks', hostId);
      await this.directory(directory);
      const file = await open(join(directory, 'owner'), constants.O_RDONLY | constants.O_NOFOLLOW);
      try { const value: unknown = JSON.parse(await file.readFile('utf8'));
        if (!value || typeof value !== 'object' || !('operationId' in value) || typeof value.operationId !== 'string') throw new Error('Invalid lock');
        return value.operationId; } finally { await file.close(); }
    } catch (error) { if (missing(error)) return null; throw error; }
  }
  async ownerActive(hostId: string): Promise<boolean> {
    if (!safeId(hostId)) throw new Error('Invalid identity');
    const file = await open(join(this.root, 'locks', hostId, 'owner'), constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const value: unknown = JSON.parse(await file.readFile('utf8'));
      if (!value || typeof value !== 'object' || !('active' in value) || !('pid' in value)
        || typeof value.pid !== 'number' || !Number.isInteger(value.pid) || value.pid <= 0) throw new Error('Invalid lock');
      if (value.active === false) return false;
      try { process.kill(value.pid, 0); return true; }
      catch (error) { return !(error && typeof error === 'object' && 'code' in error && error.code === 'ESRCH'); }
    } finally { await file.close(); }
  }
  async hold(hostId: string, operationId: string): Promise<void> {
    if (await this.lockOwner(hostId) !== operationId) throw new Error('Lock ownership mismatch');
    const path = join(this.root, 'locks', hostId, 'owner');
    const temporary = path + '.' + randomUUID();
    const file = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    try { await file.writeFile(JSON.stringify({ operationId, pid: process.pid, active: false })); await file.sync(); } finally { await file.close(); }
    await rename(temporary, path);
    await this.syncDirectory(join(this.root, 'locks', hostId));
  }
  private async syncDirectory(path: string): Promise<void> {
    const directory = await open(path, constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
  async unlock(hostId: string, operationId: string): Promise<void> {
    if (await this.lockOwner(hostId) !== operationId) throw new Error('Lock ownership mismatch');
    const path = join(this.root, 'locks', hostId);
    await unlink(join(path, 'owner')); await rmdir(path);
    await this.syncDirectory(join(this.root, 'locks'));
  }
}
function exists(error: unknown): boolean { return !!error && typeof error === 'object' && 'code' in error && error.code === 'EEXIST'; }
function missing(error: unknown): boolean { return !!error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT'; }

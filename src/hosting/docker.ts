/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
import { execFile } from 'node:child_process';
import { readFile, realpath, lstat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { isAbsolute, resolve, dirname, posix } from 'node:path';
import { isPinnedImage } from './controller.js';
import { safeId } from './journal.js';
import type { HostDriver, HostStatus } from './types.js';

export interface HostBackupService {
  /** Must make a consistent data/database snapshot; failure must throw. */
  create(hostId: string, signal: AbortSignal): Promise<string>;
  verify(hostId: string, backupId: string, signal: AbortSignal): Promise<boolean>;
  /** True only when the specific release pair permits image/data rollback. */
  rollbackCompatible(hostId: string, previous: string, target: string): Promise<boolean>;
}
export interface ComposeHost {
  hostId: string;
  composeFile: string;
  /** Owner-reviewed exact Compose-file hash. Any drift blocks execution. */
  composeSha256: string;
  projectName: string;
  service: string;
  allowedImages: readonly string[];
  /** Dedicated managed data/certificate roots. Host binds are denied by default. */
  allowedBindRoots?: readonly string[];
}
export type CommandRunner = (file: string, args: readonly string[], options: { cwd: string; env: NodeJS.ProcessEnv; signal: AbortSignal }) => Promise<string>;
export interface DockerComposeOptions {
  /** Absolute executable and a local Unix endpoint only. Never supplied in MCP arguments. */
  dockerBinary: string;
  dockerEndpoint?: string;
  hosts: readonly ComposeHost[];
  backups: HostBackupService;
  /** Verify actual selected app endpoints/behavior after Docker's configured health check. */
  applicationHealth: (hostId: string, signal: AbortSignal) => Promise<boolean>;
  runner?: CommandRunner;
}
/** Fixed local Compose targets. No SSH, shell, docker exec, installer or daemon exposure. */
export class DockerComposeDriver implements HostDriver {
  private readonly targets = new Map<string, ComposeHost>();
  private readonly endpoint: string;
  private readonly runner: CommandRunner;
  constructor(private readonly options: DockerComposeOptions) {
    this.endpoint = options.dockerEndpoint ?? 'unix:///var/run/docker.sock';
    if (!isAbsolute(options.dockerBinary) || !/^unix:\/\/\/[a-zA-Z0-9/_-]+\.sock$/.test(this.endpoint)) throw new Error('Invalid Docker host configuration');
    for (const host of options.hosts) {
      if (!safeId(host.hostId) || !safeId(host.projectName) || !safeId(host.service) || !isAbsolute(host.composeFile)
        || (host.allowedBindRoots ?? []).some(path => !isAbsolute(path) || resolve(path) !== path || forbiddenHostPath(path))
        || !/^[a-f0-9]{64}$/.test(host.composeSha256) || !host.allowedImages.length || host.allowedImages.some(image => !isPinnedImage(image)) || this.targets.has(host.hostId)) throw new Error('Invalid Compose target');
      this.targets.set(host.hostId, { ...host, allowedImages: [...host.allowedImages], allowedBindRoots: [...(host.allowedBindRoots ?? [])] });
    }
    this.runner = options.runner ?? command;
  }
  private target(hostId: string): ComposeHost {
    const target = this.targets.get(hostId); if (!target) throw new Error('Host unavailable'); return target;
  }
  private async paths(target: ComposeHost): Promise<string> {
    const file = resolve(target.composeFile);
    if (await realpath(file) !== file) throw new Error('Untrusted Compose path');
    const stat = await lstat(file);
    if (!stat.isFile() || (stat.mode & 0o022) !== 0 || stat.size > 1_000_000) throw new Error('Untrusted Compose configuration');
    const content = await readFile(file);
    if (createHash('sha256').update(content).digest('hex') !== target.composeSha256
      || /^\s*(include|extends|env_file)\s*:/m.test(content.toString('utf8'))) throw new Error('Compose configuration drift');
    return dirname(file);
  }
  private async run(target: ComposeHost, args: readonly string[], signal: AbortSignal, image?: string): Promise<string> {
    const cwd = await this.paths(target);
    signal.throwIfAborted();
    return this.runner(this.options.dockerBinary, ['--host', this.endpoint, ...args], {
      cwd,
      // Do not inherit Docker context, socket, proxy, Compose, loader or arbitrary image variables.
      env: { PATH: '/usr/local/bin:/usr/bin:/bin', DATA_FORM_IMAGE: image ?? target.allowedImages[0] }, signal,
    });
  }
  private compose(target: ComposeHost): string[] {
    return ['compose', '--project-name', target.projectName, '--project-directory', dirname(target.composeFile), '--env-file', '/dev/null', '--file', target.composeFile];
  }
  private async revision(target: ComposeHost): Promise<string> {
    await this.paths(target);
    return createHash('sha256').update(await readFile(target.composeFile)).update(JSON.stringify({ service: target.service, project: target.projectName, endpoint: this.endpoint })).digest('hex');
  }
  private async configured(target: ComposeHost, image: string, signal: AbortSignal): Promise<boolean> {
    if (!target.allowedImages.includes(image)) return false;
    const value: unknown = JSON.parse(await this.run(target, [...this.compose(target), 'config', '--format', 'json'], signal, image));
    if (!object(value) || !object(value.services)) return false;
    const service = value.services[target.service];
    // Even reviewed configuration cannot opt out of the fixed host isolation baseline.
    if (!object(service) || service.image !== image || service.build || service.privileged
      || !empty(service.cap_add) || service.env_file || service.extends || !empty(service.devices)
      || !empty(service.secrets) || !empty(service.configs) || service.credential_spec || service.provider || !empty(service.models)
      || !empty(service.device_cgroup_rules) || !empty(service.gpus) || !empty(service.volumes_from)
      || service.use_api_socket || service.runtime || service.cgroup_parent
      || service.userns_mode || service.pid || !privateNamespace(service.ipc)
      || !privateNamespace(service.uts) || !privateNamespace(service.cgroup)
      || (service.network_mode !== undefined && service.network_mode !== 'none')
      || service.command !== undefined && service.command !== null
      || service.entrypoint !== undefined && service.entrypoint !== null
      || !empty(service.post_start) || !empty(service.pre_stop)
      || !safeSecurityOptions(service.security_opt)) return false;
    if (service.cap_drop !== undefined && (!Array.isArray(service.cap_drop)
      || service.cap_drop.some(capability => typeof capability !== 'string' || !/^[A-Z_]+$/.test(capability)))) return false;
    return this.safeMounts(target, service.volumes, value.volumes);
  }
  private async safeMounts(target: ComposeHost, mounts: unknown, named: unknown): Promise<boolean> {
    if (mounts === undefined) return true;
    if (!Array.isArray(mounts)) return false;
    for (const mount of mounts) {
      if (!object(mount) || typeof mount.target !== 'string' || !posix.isAbsolute(mount.target)
        || posix.normalize(mount.target) !== mount.target || forbiddenContainerPath(mount.target)) return false;
      if (secretTarget(mount.target) && mount.read_only !== true) return false;
      if (mount.type === 'tmpfs') { if (mount.source !== undefined) return false; continue; }
      if (mount.type === 'volume') {
        if (mount.source === undefined) continue; // Anonymous Docker-managed volume.
        if (typeof mount.source !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(mount.source)
          || !object(named) || !object(named[mount.source])) return false;
        const volume = named[mount.source];
        if (!object(volume)) return false;
        if (volume.external || volume.driver_opts || volume.driver && volume.driver !== 'local'
          || volume.name && (typeof volume.name !== 'string' || !volume.name.startsWith(target.projectName + '_'))) return false;
        continue;
      }
      if (mount.type !== 'bind' || typeof mount.source !== 'string' || !isAbsolute(mount.source)
        || forbiddenHostPath(mount.source) || !target.allowedBindRoots?.some(root => within(mount.source as string, root))) return false;
      if (object(mount.bind) && mount.bind.propagation && mount.bind.propagation !== 'rprivate') return false;
      if (certificatePath(mount.source) && mount.read_only !== true) return false;
      try {
        if (await realpath(mount.source) !== mount.source) return false;
        for (const root of target.allowedBindRoots) if (within(mount.source, root) && await realpath(root) !== root) return false;
        const stat = await lstat(mount.source);
        if (!stat.isDirectory() && !stat.isFile()) return false; // Includes daemon sockets/devices.
      } catch { return false; }
    }
    return true;
  }
  async status(hostId: string, signal: AbortSignal): Promise<HostStatus> {
    const target = this.target(hostId);
    const raw = await this.run(target, [...this.compose(target), 'ps', '--format', 'json', target.service], signal);
    const rows: unknown = raw.trim().startsWith('[') ? JSON.parse(raw) : raw.trim().split('\n').filter(Boolean).map(line => JSON.parse(line));
    if (!Array.isArray(rows) || rows.length !== 1 || !object(rows[0]) || typeof rows[0].ID !== 'string' || !/^[a-f0-9]{12,64}$/.test(rows[0].ID)) throw new Error('Managed container unavailable');
    const row = rows[0]; const containerId = String(row.ID);
    const image: unknown = JSON.parse(await this.run(target, ['container', 'inspect', '--format', '{{json .Config.Image}}', containerId], signal));
    if (typeof image !== 'string' || !isPinnedImage(image)) throw new Error('Managed image must be pinned');
    return { image, configRevision: await this.revision(target), healthy: row.State === 'running' && row.Health === 'healthy' };
  }
  async preflight(hostId: string, image: string, signal: AbortSignal) {
    const target = this.target(hostId);
    const current = await this.status(hostId, signal);
    return { ready: await this.configured(target, image, signal), rollbackCompatible: await this.options.backups.rollbackCompatible(hostId, current.image, image) };
  }
  async backup(hostId: string, signal: AbortSignal): Promise<string> {
    this.target(hostId);
    const id = await this.options.backups.create(hostId, signal);
    if (!safeId(id) || !await this.options.backups.verify(hostId, id, signal)) throw new Error('Backup unavailable');
    return id;
  }
  async apply(hostId: string, image: string, signal: AbortSignal): Promise<void> {
    const target = this.target(hostId);
    if (!await this.configured(target, image, signal)) throw new Error('Unapproved image/configuration');
    await this.run(target, [...this.compose(target), 'pull', target.service], signal, image);
    await this.run(target, [...this.compose(target), 'up', '--detach', '--no-build', '--no-deps', '--pull', 'never', '--wait', '--wait-timeout', '60', target.service], signal, image);
  }
  async health(hostId: string, signal: AbortSignal): Promise<boolean> {
    return (await this.status(hostId, signal)).healthy && await this.options.applicationHealth(hostId, signal);
  }
  async rollback(hostId: string, image: string, backupId: string, signal: AbortSignal): Promise<void> {
    const target = this.target(hostId);
    if (!safeId(backupId) || !await this.options.backups.verify(hostId, backupId, signal) || !await this.configured(target, image, signal)) throw new Error('Rollback unavailable');
    await this.run(target, [...this.compose(target), 'stop', target.service], signal, image);
    // Compatibility means the old image can use current data. Do not restore an
    // old database snapshot and discard submissions written after the backup.
    await this.apply(hostId, image, signal);
  }
}
function empty(value: unknown): boolean { return value === undefined || value === null || Array.isArray(value) && value.length === 0; }
function privateNamespace(value: unknown): boolean { return value === undefined || value === null || value === 'private'; }
function safeSecurityOptions(value: unknown): boolean {
  return value === undefined || Array.isArray(value) && value.every(option => option === 'no-new-privileges:true' || option === 'no-new-privileges=true');
}
function within(path: string, root: string): boolean { return path === root || path.startsWith(root + '/'); }
function certificatePath(path: string): boolean { return ['/etc/letsencrypt', '/etc/ssl/certs', '/private/etc/letsencrypt', '/private/etc/ssl/certs'].some(root => within(path, root)); }
function secretTarget(path: string): boolean { return certificatePath(path) || within(path, '/run/secrets'); }
function forbiddenHostPath(path: string): boolean {
  if (resolve(path) !== path || path === '/' || /(?:^|\/)(?:docker|containerd|podman)\.sock(?:\/|$)/i.test(path)) return true;
  if (['/home', '/Users', '/srv', '/tmp', '/opt', '/mnt', '/media'].includes(path)
    || /(?:^|\/)(?:\.ssh|\.aws|\.docker|\.kube)(?:\/|$)/.test(path)) return true;
  if ((within(path, '/etc') || within(path, '/private/etc')) && !certificatePath(path)) return true;
  return ['/proc', '/sys', '/dev', '/run', '/var/run', '/private/var/run', '/var/lib/docker', '/var/lib/containerd', '/boot', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/root'].some(root => within(path, root) || within(root, path));
}
function forbiddenContainerPath(path: string): boolean {
  // Mounting application/code roots would bypass the approved image/entrypoint.
  return !['/data', '/var/lib/data-form', '/run/secrets', '/etc/ssl/certs', '/etc/letsencrypt', '/tmp', '/var/tmp'].some(root => within(path, root))
    || /(?:^|\/)(?:docker|containerd|podman)\.sock(?:\/|$)/i.test(path);
}
function object(value: unknown): value is Record<string, unknown> { return !!value && typeof value === 'object' && !Array.isArray(value); }
function command(file: string, args: readonly string[], options: { cwd: string; env: NodeJS.ProcessEnv; signal: AbortSignal }): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(file, [...args], { ...options, encoding: 'utf8', maxBuffer: 1_000_000, windowsHide: true }, (error, stdout) => {
      if (error) reject(new Error('Docker command unavailable')); else resolve(stdout);
    });
  });
}

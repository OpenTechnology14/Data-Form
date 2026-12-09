/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
export type HostAction = 'host:read' | 'host:update' | 'host:rollback';
export interface ManagementSecurityContext {
  moduleId: 'AR-NETSEC-01';
  revision: string;
  principalId: string;
  allowedActions: readonly HostAction[];
  targets: readonly { hostId: string; imageDigests: readonly string[] }[];
}
export interface HostStatus { image: string; configRevision: string; healthy: boolean }
export interface HostPreflight { ready: boolean; rollbackCompatible: boolean }
export interface HostDriver {
  status(hostId: string, signal: AbortSignal): Promise<HostStatus>;
  preflight(hostId: string, image: string, signal: AbortSignal): Promise<HostPreflight>;
  backup(hostId: string, signal: AbortSignal): Promise<string>;
  apply(hostId: string, image: string, signal: AbortSignal): Promise<void>;
  health(hostId: string, signal: AbortSignal): Promise<boolean>;
  rollback(hostId: string, image: string, backupId: string, signal: AbortSignal): Promise<void>;
}
export interface HostUpdatePlan {
  id: string;
  principalId: string;
  securityRevision: string;
  hostId: string;
  previousImage: string;
  targetImage: string;
  configRevision: string;
  rollbackCompatible: boolean;
  createdAt: string;
  expiresAt: string;
}
export type OperationState = 'preflight' | 'backing_up' | 'applying' | 'checking' | 'rolling_back' | 'succeeded' | 'rolled_back' | 'failed' | 'needs_recovery';
export interface HostOperation {
  id: string;
  planId: string;
  principalId: string;
  hostId: string;
  state: OperationState;
  updatedAt: string;
  backupId?: string;
  reason?: 'cancelled' | 'update_unavailable' | 'recovery_required';
}
export interface UpdateApproval {
  plan: Readonly<HostUpdatePlan>;
  operationId: string;
  principalId: string;
  action: 'update' | 'rollback';
  proof: string;
}
export interface HostControllerOptions {
  journalRoot: string;
  driver: HostDriver;
  /** Must resolve fresh, validated central-module policy and caller permissions. */
  authorize: () => Promise<ManagementSecurityContext | null>;
  /** Verify an authenticated, expiring approval bound to every supplied field. */
  approve: (request: UpdateApproval) => Promise<boolean>;
  timeoutMs?: number;
  planTtlMs?: number;
}

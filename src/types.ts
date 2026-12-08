/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
export interface ProjectReadScope {
  userId: string;
  orgId: string;
  projectId: string;
  role: 'admin' | 'member' | 'viewer';
  isPlatformOwner?: boolean;
}
export type ProjectReadToolName = 'query_items' | 'get_project_summary' | 'summarize_activity';
/** Trusted server-side dependencies. Never construct these from MCP arguments. */
export interface ProjectReadBackend {
  /** Recheck live organization, ownership/membership and role on EVERY call. */
  canReadProject(scope: Readonly<ProjectReadScope>): Promise<boolean>;
  /** Enforce the bound scope in the actual data query; return only authorized data. */
  executeRead(name: ProjectReadToolName, args: Readonly<Record<string, unknown>>, scope: Readonly<ProjectReadScope>): Promise<string>;
}

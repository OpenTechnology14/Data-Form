/** Copyright 2026 OpenTechnology contributors. SPDX-License-Identifier: Apache-2.0 */
export interface StoredDocument<T> { data: T; revision: string }
/** Revisions identify the exact read state. Conflicts must never overwrite newer data. */
export interface DocumentStore<T> {
  read(): Promise<StoredDocument<T> | null>;
  compareAndSwap(expectedRevision: string | null, data: T): Promise<string>;
}
export class StoreConflict extends Error {
  constructor() { super('Workspace changed; refresh and retry.'); this.name = 'StoreConflict'; }
}

/**
 * [DESS] reconcile/errors.ts — usage errors for the read-only Phase 6D
 * reconciliation subsystem. These are invalid operator inputs only; no
 * evidence is read, written or inferred when one is thrown.
 */

export class ReconciliationUsageError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(`[DESS] ${message}`);
    this.name = 'ReconciliationUsageError';
    this.code = code;
  }
}

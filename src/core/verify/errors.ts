/**
 * [DESS] verify/errors.ts — small error helpers for the Phase 6C verification
 * subsystem.
 *
 * Two distinct failure classes are kept apart on purpose:
 *   - VerificationUsageError: invalid operator input/configuration. Nothing is
 *     observed or persisted; the CLI exits with a usage error.
 *   - Component failures: an unexpected throw from DNS/SMTP/persistence. The
 *     assessment is recorded honestly as unsuccessful (ASSESSMENT_FAILED) with
 *     a sanitized diagnostic; one domain never aborts the whole batch.
 */

/** Invalid operator input or SMTP opt-in configuration (no side effects). */
export class VerificationUsageError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(`[DESS] ${message}`);
    this.name = 'VerificationUsageError';
    this.code = code;
  }
}

/**
 * Collapses control characters and bounds diagnostics. Never returns raw
 * multi-line remote text; never includes source artifact content.
 */
export function sanitizeVerificationError(input: unknown, maxLength = 300): string {
  const raw = input instanceof Error ? input.message : typeof input === 'string' ? input : String(input);
  const collapsed = raw
    .replace(/[\r\n\t]+/g, ' | ')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .trim();
  if (collapsed.length === 0) return 'unspecified failure';
  return collapsed.length > maxLength ? `${collapsed.slice(0, maxLength - 1)}…` : collapsed;
}

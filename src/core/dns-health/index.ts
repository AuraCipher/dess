/**
 * [DESS] dns-health/index.ts — public surface of the Phase 6K.3/6K.4 read-only
 * DNS health diagnostic.
 *
 * This module has no database, HTTP server, SMTP, source-sync or enforcement
 * dependency. Importing it cannot write state or change host configuration.
 */

export * from './types';
export * from './discovery';
export * from './metrics';
export * from './qualification';
export * from './run';

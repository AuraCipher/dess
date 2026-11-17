/**
 * [DESS] Standalone executable entry point (OD-05).
 *
 * Responsibilities (directive §9): load the optional `.env` file, validate the
 * server environment, compose the verification server over ONE canonical
 * `EmailShield` runtime, listen, and install the process signal listeners —
 * THE STANDALONE EXECUTABLE IS THE ONLY PLACE THAT INSTALLS SIGNAL LISTENERS
 * (EX-28/§8.14: the reusable library and the server factory never do).
 *
 * Importing this module starts the server unconditionally: it is an
 * EXECUTABLE, not a library — tests and embedding hosts must import
 * `createVerificationServer` from `./api` instead (the library entry point
 * `src/core/index.ts` never starts any HTTP server).
 *
 * Startup order: environment validation failures and runtime composition
 * failures exit(1) BEFORE anything listens — never a silently degraded or
 * insecure fallback. On SIGTERM/SIGINT the server stops accepting new
 * verifications, lets in-flight requests finish per the runtime's contracts,
 * closes the SQLite store and timers cleanly, and exits 0.
 */
import { createVerificationServer } from './api';
import { loadEnvironmentFile, parseServerEnvironment } from './env';

const EXIT_OK = 0;
const EXIT_FAILURE = 1;

async function main(): Promise<void> {
  loadEnvironmentFile();
  const serverConfig = parseServerEnvironment(process.env);

  const handle = createVerificationServer({ server: serverConfig });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return; // repeated signals never double-close the runtime
    shuttingDown = true;
    handle
      .close()
      .then(() => process.exit(EXIT_OK))
      .catch((error: unknown) => {
        const message = error instanceof Error ? error.message : String(error);
        process.stderr.write(`[DESS server] shutdown after ${signal} failed: ${message}\n`);
        process.exit(EXIT_FAILURE);
      });
  };
  /* The executable owns the signal contract; one listener per signal. */
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));

  try {
    await handle.start();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`[DESS server] startup failed: ${message}\n`);
    process.exit(EXIT_FAILURE);
  }

  const address = handle.app.server.address();
  const port = typeof address === 'object' && address !== null ? address.port : serverConfig.port;
  handle.app.log.info(
    { bindHost: serverConfig.bindHost, port, remoteBind: serverConfig.allowRemoteBind },
    'verification API listening',
  );
  process.stdout.write(
    `[DESS] verification API listening on http://${serverConfig.bindHost}:${port} ` +
      '(POST /v1/verify; health: /health/live, /health/ready)\n',
  );
}

main().catch((error: unknown) => {
  /* Never print configuration values or secrets here: parseServerEnvironment
   * and createVerificationServer produce secret-free messages by contract. */
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`[DESS server] startup failed: ${message}\n`);
  process.exit(EXIT_FAILURE);
});

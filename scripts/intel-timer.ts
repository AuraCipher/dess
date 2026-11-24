/**
 * [DESS] intel-timer.ts — install/validate/status/enable/disable/uninstall the
 * USER-LEVEL systemd timer for scheduled intelligence synchronization
 * (Phase 6H; DESS_DECISIONS.md §8.24).
 *
 * SEPARATION OF OPERATIONS (mandatory):
 *   install   → writes units + daemon-reload; NEVER enables or starts the timer
 *   enable    → explicit `systemctl --user enable --now ...timer`
 *   disable   → explicit `systemctl --user disable --now ...timer`
 *   uninstall → best-effort disable, then removes only the two unit files
 *
 * Units are installed under `~/.config/systemd/user/` (never system-wide,
 * never inside the repository). The tracked templates live in
 * `ops/systemd/user/`. No lingering is enabled, no login/session policy is
 * changed, and no MaxMind credentials or environment secrets are written.
 *
 * Usage:
 *   tsx scripts/intel-timer.ts install|validate|status|enable|disable|uninstall
 *       [--unit-dir <path>]
 */

import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

import { findProjectRoot } from '../src/core/db/database-path';

const LOG_TAG = '[DESS]';
const SERVICE_NAME = 'dess-intel-sync.service';
const TIMER_NAME = 'dess-intel-sync.timer';
const TEMPLATE_SERVICE = 'dess-intel-sync.service.template';
const TEMPLATE_TIMER = 'dess-intel-sync.timer.template';

export interface CommandResult {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly error: string | null;
}

export type CommandRunner = (command: string, args: readonly string[]) => CommandResult;

export interface UnitRenderOptions {
  readonly projectRoot: string;
  readonly nodeExecutable: string;
  readonly runnerPath: string;
}

export interface RenderResult {
  readonly service: string;
  readonly timer: string;
}

function moduleDirectory(): string {
  return typeof __dirname === 'string' && __dirname.length > 0
    ? __dirname
    : resolve(process.cwd(), 'scripts');
}

export function defaultProjectRoot(): string {
  const root = findProjectRoot(moduleDirectory());
  if (root === null) {
    throw new Error('[DESS] cannot locate the project root (package.json) for timer templates');
  }
  return root;
}

export function defaultUnitDirectory(): string {
  return join(homedir(), '.config', 'systemd', 'user');
}

export function runnerPathFor(projectRoot: string): string {
  return join(projectRoot, 'dist', 'scripts', 'scheduled-sync-intelligence.js');
}

export function templateDirectory(projectRoot: string): string {
  return join(projectRoot, 'ops', 'systemd', 'user');
}

/**
 * Render both tracked templates. Unknown placeholders are rejected so a
 * template edit cannot silently install a broken/incomplete unit.
 */
export function renderUnitTemplates(options: UnitRenderOptions): RenderResult {
  const directory = templateDirectory(options.projectRoot);
  const replacements: Readonly<Record<string, string>> = {
    '@PROJECT_ROOT@': resolve(options.projectRoot),
    '@NODE_EXECUTABLE@': resolve(options.nodeExecutable),
    '@RUNNER_PATH@': resolve(options.runnerPath),
  };
  const render = (templateName: string): string => {
    const source = readFileSync(join(directory, templateName), 'utf8');
    let rendered = source;
    for (const [token, value] of Object.entries(replacements)) {
      rendered = rendered.split(token).join(value);
    }
    const unresolved = /@[A-Z0-9_]+@/.exec(rendered);
    if (unresolved !== null) {
      throw new Error(`[DESS] unresolved placeholder ${unresolved[0]} in ${templateName}`);
    }
    return rendered;
  };
  return {
    service: render(TEMPLATE_SERVICE),
    timer: render(TEMPLATE_TIMER),
  };
}

export function defaultCommandRunner(command: string, args: readonly string[]): CommandResult {
  const result = spawnSync(command, [...args], {
    encoding: 'utf8',
    timeout: 15_000,
    env: process.env,
  });
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error === undefined ? null : result.error.message,
  };
}

function commandAvailable(
  runCommand: CommandRunner,
  command: string,
  args: readonly string[] = ['--version'],
): boolean {
  const result = runCommand(command, args);
  return result.error === null && result.status !== null;
}

function printCommandFailure(label: string, result: CommandResult): void {
  const detail = (result.error ?? result.stderr).trim().replace(/[\r\n]+/g, ' ');
  console.warn(`${LOG_TAG} ${label} failed${detail.length > 0 ? `: ${detail.slice(0, 240)}` : ''}`);
}

export interface InstallTimerOptions extends UnitRenderOptions {
  readonly unitDirectory?: string;
  readonly runCommand?: CommandRunner;
  /** The compiled runner must exist before a unit can point at it. */
  readonly requireRunner?: boolean;
}

export interface InstallTimerResult {
  readonly servicePath: string;
  readonly timerPath: string;
  readonly rendered: RenderResult;
  readonly daemonReloaded: boolean;
}

/**
 * Install (write) the unit files only. This function has no enable/start path
 * and therefore cannot activate the timer.
 */
export function installIntelTimer(options: InstallTimerOptions): InstallTimerResult {
  const unitDirectory = resolve(options.unitDirectory ?? defaultUnitDirectory());
  const runCommand = options.runCommand ?? defaultCommandRunner;
  if (options.requireRunner !== false && !existsSync(options.runnerPath)) {
    throw new Error(
      `${LOG_TAG} compiled runner is missing (${options.runnerPath}); run "npm run build" before installing the timer`,
    );
  }
  if (!existsSync(options.nodeExecutable)) {
    throw new Error(`${LOG_TAG} node executable not found: ${options.nodeExecutable}`);
  }
  const rendered = renderUnitTemplates(options);
  mkdirSync(unitDirectory, { recursive: true });
  const servicePath = join(unitDirectory, SERVICE_NAME);
  const timerPath = join(unitDirectory, TIMER_NAME);
  writeFileSync(servicePath, rendered.service, { encoding: 'utf8', mode: 0o644 });
  writeFileSync(timerPath, rendered.timer, { encoding: 'utf8', mode: 0o644 });

  /* Reload the user manager so the new files are known. daemon-reload does
   * NOT enable or start anything. Failure is reported but does not roll back
   * the installed files (the operator can retry). */
  const reload = runCommand('systemctl', ['--user', 'daemon-reload']);
  const daemonReloaded = reload.error === null && reload.status === 0;
  if (!daemonReloaded) {
    printCommandFailure('systemctl --user daemon-reload', reload);
  }
  return { servicePath, timerPath, rendered, daemonReloaded };
}

export interface ValidateTimerOptions {
  readonly unitDirectory?: string;
  readonly runCommand?: CommandRunner;
  readonly checkSystemd?: boolean;
}

export interface ValidateTimerResult {
  readonly ok: boolean;
  readonly problems: readonly string[];
  readonly systemdVerify: 'passed' | 'failed' | 'unavailable' | 'skipped';
}

function readRequired(path: string, problems: string[]): string | null {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    problems.push(`missing or unreadable unit: ${path}`);
    return null;
  }
}

/**
 * Validate the installed units structurally and (where available) with
 * `systemd-analyze verify`. Never starts, enables or daemon-reloads.
 */
export function validateInstalledTimer(options: ValidateTimerOptions = {}): ValidateTimerResult {
  const unitDirectory = resolve(options.unitDirectory ?? defaultUnitDirectory());
  const runCommand = options.runCommand ?? defaultCommandRunner;
  const problems: string[] = [];
  const servicePath = join(unitDirectory, SERVICE_NAME);
  const timerPath = join(unitDirectory, TIMER_NAME);
  const service = readRequired(servicePath, problems);
  const timer = readRequired(timerPath, problems);

  if (service !== null) {
    if (!/^Type=oneshot$/m.test(service)) problems.push('service must be Type=oneshot');
    if (!/^WorkingDirectory=\//m.test(service)) problems.push('service must set an absolute WorkingDirectory');
    const exec = /^ExecStart=(.+)$/m.exec(service)?.[1]?.trim() ?? '';
    if (!exec.startsWith('/')) problems.push('service ExecStart must use an absolute executable path');
    if (/\b(?:sh|bash|zsh)\b\s+-[a-z]*c\b/.test(exec)) {
      problems.push('service ExecStart must not depend on a login/interactive shell');
    }
    if (/^Environment=.*(?:KEY|TOKEN|SECRET|PASSWORD)=/im.test(service)) {
      problems.push('service must not embed credentials in Environment=');
    }
    if (!/scheduled-sync-intelligence\.js/.test(exec)) {
      problems.push('service ExecStart must invoke the scheduled synchronization runner');
    }
  }

  if (timer !== null) {
    if (!/^OnCalendar=daily$/m.test(timer)) problems.push('timer must use OnCalendar=daily');
    if (!/^Persistent=true$/m.test(timer)) problems.push('timer must set Persistent=true');
    if (!/^RandomizedDelaySec=20m$/m.test(timer)) problems.push('timer must set RandomizedDelaySec=20m');
    if (!/^Unit=dess-intel-sync\.service$/m.test(timer)) problems.push('timer must reference dess-intel-sync.service');
    if (!/^WantedBy=timers\.target$/m.test(timer)) problems.push('timer must be installable in timers.target');
  }

  let systemdVerify: ValidateTimerResult['systemdVerify'] = 'skipped';
  if (options.checkSystemd !== false && problems.length === 0) {
    if (!commandAvailable(runCommand, 'systemd-analyze')) {
      systemdVerify = 'unavailable';
    } else {
      const verify = runCommand('systemd-analyze', ['verify', servicePath, timerPath]);
      if (verify.error !== null) {
        systemdVerify = 'unavailable';
      } else if (verify.status === 0) {
        systemdVerify = 'passed';
      } else {
        systemdVerify = 'failed';
        const detail = (verify.stderr || verify.stdout).trim().replace(/[\r\n]+/g, ' ');
        problems.push(`systemd-analyze verify failed: ${detail.slice(0, 300)}`);
      }
    }
  }
  return { ok: problems.length === 0, problems, systemdVerify };
}

export interface StatusTimerOptions {
  readonly unitDirectory?: string;
  readonly runCommand?: CommandRunner;
}

export interface TimerStatus {
  readonly serviceInstalled: boolean;
  readonly timerInstalled: boolean;
  readonly enabled: string | null;
  readonly active: string | null;
  readonly nextElapse: string | null;
  readonly lastTrigger: string | null;
  readonly systemdAvailable: boolean;
}

function systemctlShow(
  runCommand: CommandRunner,
  property: string,
): string | null {
  const result = runCommand('systemctl', [
    '--user',
    'show',
    TIMER_NAME,
    `--property=${property}`,
    '--value',
  ]);
  if (result.error !== null || result.status !== 0) return null;
  const value = result.stdout.trim();
  return value.length === 0 ? null : value;
}

/** Read-only timer status; never enables, disables, starts or stops. */
export function timerStatus(options: StatusTimerOptions = {}): TimerStatus {
  const unitDirectory = resolve(options.unitDirectory ?? defaultUnitDirectory());
  const runCommand = options.runCommand ?? defaultCommandRunner;
  const systemdAvailable = commandAvailable(runCommand, 'systemctl', ['--user', 'is-system-running']);
  return {
    serviceInstalled: existsSync(join(unitDirectory, SERVICE_NAME)),
    timerInstalled: existsSync(join(unitDirectory, TIMER_NAME)),
    enabled: systemctlShow(runCommand, 'UnitFileState'),
    active: systemctlShow(runCommand, 'ActiveState'),
    nextElapse: systemctlShow(runCommand, 'NextElapseUSecRealtime'),
    lastTrigger: systemctlShow(runCommand, 'LastTriggerUSec'),
    systemdAvailable,
  };
}

export interface ActivationOptions {
  readonly runCommand?: CommandRunner;
}

export interface ActivationResult {
  readonly ok: boolean;
  readonly output: string;
}

/** Explicit activation — the ONLY path that enables/starts the timer. */
export function enableIntelTimer(options: ActivationOptions = {}): ActivationResult {
  const runCommand = options.runCommand ?? defaultCommandRunner;
  const reload = runCommand('systemctl', ['--user', 'daemon-reload']);
  if (reload.error !== null || reload.status !== 0) {
    return { ok: false, output: (reload.stderr || reload.error || 'daemon-reload failed').trim() };
  }
  const result = runCommand('systemctl', ['--user', 'enable', '--now', TIMER_NAME]);
  return {
    ok: result.error === null && result.status === 0,
    output: (result.stderr || result.stdout || result.error || '').trim(),
  };
}

/** Explicit deactivation; keeps the installed unit files. */
export function disableIntelTimer(options: ActivationOptions = {}): ActivationResult {
  const runCommand = options.runCommand ?? defaultCommandRunner;
  const result = runCommand('systemctl', ['--user', 'disable', '--now', TIMER_NAME]);
  return {
    ok: result.error === null && result.status === 0,
    output: (result.stderr || result.stdout || result.error || '').trim(),
  };
}

/** Remove ONLY the two installed unit files after a best-effort disable. */
export function uninstallIntelTimer(
  options: ActivationOptions & { readonly unitDirectory?: string } = {},
): { readonly disabled: boolean; readonly removed: readonly string[] } {
  const unitDirectory = resolve(options.unitDirectory ?? defaultUnitDirectory());
  const disabled = disableIntelTimer(options).ok;
  const removed: string[] = [];
  for (const name of [TIMER_NAME, SERVICE_NAME]) {
    const path = join(unitDirectory, name);
    try {
      unlinkSync(path);
      removed.push(path);
    } catch {
      /* already absent */
    }
  }
  return { disabled, removed };
}

function printUsage(): void {
  console.error(
    [
      'Usage: tsx scripts/intel-timer.ts <command> [--unit-dir <path>]',
      'Commands:',
      '  install    write user units and daemon-reload (NEVER enables/starts)',
      '  validate   structural + systemd-analyze verification of installed units',
      '  status     show installed/enabled/active state and next trigger',
      '  enable     explicitly enable and start the timer',
      '  disable    explicitly disable and stop the timer',
      '  uninstall  disable best-effort and remove the two installed unit files',
    ].join('\n'),
  );
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let command: string | undefined;
  let unitDirectory: string | undefined;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--unit-dir') {
      unitDirectory = argv[(index += 1)];
      if (unitDirectory === undefined || unitDirectory.length === 0) {
        printUsage();
        return 2;
      }
      continue;
    }
    if (command !== undefined) {
      printUsage();
      return 2;
    }
    command = arg;
  }
  if (command === undefined) {
    printUsage();
    return 2;
  }

  try {
    switch (command) {
      case 'install': {
        const projectRoot = defaultProjectRoot();
        const result = installIntelTimer({
          projectRoot,
          nodeExecutable: process.execPath,
          runnerPath: runnerPathFor(projectRoot),
          ...(unitDirectory === undefined ? {} : { unitDirectory }),
        });
        console.log(`${LOG_TAG} installed ${result.servicePath}`);
        console.log(`${LOG_TAG} installed ${result.timerPath}`);
        console.log(`${LOG_TAG} daemon-reload: ${result.daemonReloaded ? 'ok' : 'failed (retry manually)'}`);
        console.log(`${LOG_TAG} timer is NOT enabled; activate explicitly with: npm run timer:intel:enable`);
        return 0;
      }
      case 'validate': {
        const result = validateInstalledTimer({
          ...(unitDirectory === undefined ? {} : { unitDirectory }),
        });
        console.log(`${LOG_TAG} validation: ${result.ok ? 'ok' : 'FAILED'}`);
        console.log(`${LOG_TAG} systemd-analyze: ${result.systemdVerify}`);
        for (const problem of result.problems) console.error(`${LOG_TAG} ${problem}`);
        return result.ok ? 0 : 1;
      }
      case 'status': {
        const status = timerStatus({
          ...(unitDirectory === undefined ? {} : { unitDirectory }),
        });
        console.log(`${LOG_TAG} service installed: ${status.serviceInstalled ? 'yes' : 'no'}`);
        console.log(`${LOG_TAG} timer installed: ${status.timerInstalled ? 'yes' : 'no'}`);
        console.log(`${LOG_TAG} enabled: ${status.enabled ?? 'unknown'}`);
        console.log(`${LOG_TAG} active: ${status.active ?? 'unknown'}`);
        console.log(`${LOG_TAG} next elapse: ${status.nextElapse ?? 'unknown'}`);
        console.log(`${LOG_TAG} last trigger: ${status.lastTrigger ?? 'unknown'}`);
        if (!status.systemdAvailable) {
          console.warn(`${LOG_TAG} user systemd manager is not reachable; file state shown only`);
        }
        return 0;
      }
      case 'enable': {
        const result = enableIntelTimer();
        if (!result.ok) {
          console.error(`${LOG_TAG} enable failed: ${result.output}`);
          return 1;
        }
        console.log(`${LOG_TAG} timer enabled and started explicitly`);
        return 0;
      }
      case 'disable': {
        const result = disableIntelTimer();
        if (!result.ok) {
          console.error(`${LOG_TAG} disable failed: ${result.output}`);
          return 1;
        }
        console.log(`${LOG_TAG} timer disabled and stopped`);
        return 0;
      }
      case 'uninstall': {
        const result = uninstallIntelTimer({
          ...(unitDirectory === undefined ? {} : { unitDirectory }),
        });
        console.log(`${LOG_TAG} disable: ${result.disabled ? 'ok' : 'not active/unknown'}`);
        for (const path of result.removed) console.log(`${LOG_TAG} removed ${path}`);
        return 0;
      }
      default:
        printUsage();
        return 2;
    }
  } catch (error) {
    console.error(`${LOG_TAG} ${command} failed: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

/* CLI entry (only when executed directly; never on import from tests). */
const invokedDirectly = typeof require !== 'undefined' && require.main === module;
if (invokedDirectly) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error: unknown) => {
      console.error(`${LOG_TAG} unexpected failure: ${error instanceof Error ? error.message : String(error)}`);
      process.exitCode = 1;
    });
}

export { SERVICE_NAME, TIMER_NAME };

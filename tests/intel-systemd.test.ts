/**
 * [DESS] Phase 6H test suite — user systemd timer templates and installer.
 *
 * Proves the daily policy (daily + Persistent + RandomizedDelaySec), the
 * oneshot service relationship, an absolute no-shell execution path, tracked
 * templates outside the installed location, and the mandatory separation:
 * installation writes units and daemon-reloads but NEVER enables or starts the
 * timer. `systemd-analyze verify` is exercised where the host provides it.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  SERVICE_NAME,
  TIMER_NAME,
  disableIntelTimer,
  enableIntelTimer,
  installIntelTimer,
  renderUnitTemplates,
  runnerPathFor,
  timerStatus,
  uninstallIntelTimer,
  validateInstalledTimer,
  type CommandResult,
  type CommandRunner,
} from '../scripts/intel-timer';
import { findProjectRoot } from '../src/core/db/database-path';
import { cleanupTempDir, makeTempDir } from './helpers';

let tempDir = '';
let unitDir = '';
let projectRoot = '';

const PROJECT_ROOT = findProjectRoot(process.cwd());
if (PROJECT_ROOT === null) throw new Error('test must run inside the DESS project');

function ok(stdout = ''): CommandResult {
  return { status: 0, stdout, stderr: '', error: null };
}

function installRunner(projectRootPath: string): string {
  const path = runnerPathFor(projectRootPath);
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, '// test runner\n');
  chmodSync(path, 0o755);
  return path;
}

function recordingRunner(
  respond: (command: string, args: readonly string[]) => CommandResult = () => ok(),
): { run: CommandRunner; calls: Array<{ command: string; args: readonly string[] }> } {
  const calls: Array<{ command: string; args: readonly string[] }> = [];
  return {
    calls,
    run: (command, args) => {
      calls.push({ command, args });
      return respond(command, args);
    },
  };
}

beforeEach(() => {
  tempDir = makeTempDir('dess-systemd-');
  unitDir = join(tempDir, 'user-units');
  projectRoot = join(tempDir, 'project');
  /* The renderer reads tracked templates from the REAL project; the installed
   * location is always the temporary directory. */
  mkdirSync(projectRoot, { recursive: true });
});

afterEach(() => {
  cleanupTempDir(tempDir);
});

describe('tracked user unit templates', () => {
  it('renders a oneshot service with an absolute, shell-free runner path', () => {
    const runnerPath = join(tempDir, 'dist', 'scripts', 'scheduled-sync-intelligence.js');
    const rendered = renderUnitTemplates({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
    });
    expect(rendered.service).toContain('Description=DESS intelligence source synchronization');
    expect(rendered.service).toMatch(/^Type=oneshot$/m);
    expect(rendered.service).toMatch(/^WorkingDirectory=\//m);
    expect(rendered.service).toContain(`ExecStart=${process.execPath} ${runnerPath}`);
    expect(rendered.service).not.toMatch(/\b(?:sh|bash|zsh)\b\s+-[a-z]*c\b/);
    expect(rendered.service).not.toMatch(/^Environment=.*(?:KEY|TOKEN|SECRET|PASSWORD)=/im);
    expect(rendered.service).not.toMatch(/maxmind|mmdb|DESS_API_KEYS/i);
    expect(rendered.service).not.toContain('@');
  });

  it('renders the daily persistent randomized timer wired to the service', () => {
    const rendered = renderUnitTemplates({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath: join(tempDir, 'runner.js'),
    });
    expect(rendered.timer).toMatch(/^OnCalendar=daily$/m);
    expect(rendered.timer).toMatch(/^Persistent=true$/m);
    expect(rendered.timer).toMatch(/^RandomizedDelaySec=20m$/m);
    expect(rendered.timer).toMatch(/^Unit=dess-intel-sync\.service$/m);
    expect(rendered.timer).toMatch(/^WantedBy=timers\.target$/m);
    expect(rendered.timer).not.toContain('@');
  });
});

describe('installation and activation separation', () => {
  it('install writes only the two user units and never enables/starts the timer', () => {
    const runnerPath = installRunner(projectRoot);
    const recorder = recordingRunner();
    const result = installIntelTimer({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
      unitDirectory: unitDir,
      runCommand: recorder.run,
    });

    expect(result.servicePath).toBe(join(unitDir, SERVICE_NAME));
    expect(result.timerPath).toBe(join(unitDir, TIMER_NAME));
    expect(existsSync(result.servicePath)).toBe(true);
    expect(existsSync(result.timerPath)).toBe(true);
    expect(readFileSync(result.servicePath, 'utf8')).toContain(runnerPath);
    expect(readFileSync(result.timerPath, 'utf8')).toContain('OnCalendar=daily');
    expect(result.daemonReloaded).toBe(true);

    const mutations = recorder.calls.filter(({ args }) =>
      args.some((arg) => ['enable', 'start', 'restart', 'try-restart', 'reload-or-restart'].includes(arg)),
    );
    expect(mutations).toEqual([]);
    expect(recorder.calls).toEqual([
      { command: 'systemctl', args: ['--user', 'daemon-reload'] },
    ]);
    /* Installed outside the repository. */
    expect(result.servicePath.startsWith(PROJECT_ROOT as string)).toBe(false);
  });

  it('install refuses to point at a missing compiled runner', () => {
    expect(() =>
      installIntelTimer({
        projectRoot: PROJECT_ROOT as string,
        nodeExecutable: process.execPath,
        runnerPath: join(projectRoot, 'missing.js'),
        unitDirectory: unitDir,
        runCommand: recordingRunner().run,
      }),
    ).toThrow(/compiled runner is missing/);
    expect(existsSync(unitDir)).toBe(false);
  });

  it('validation passes structurally and with systemd-analyze where available', () => {
    const runnerPath = installRunner(projectRoot);
    installIntelTimer({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
      unitDirectory: unitDir,
      runCommand: recordingRunner().run,
    });
    const structural = validateInstalledTimer({ unitDirectory: unitDir, checkSystemd: false });
    expect(structural.ok).toBe(true);
    expect(structural.problems).toEqual([]);

    const verified = validateInstalledTimer({ unitDirectory: unitDir });
    expect(['passed', 'unavailable']).toContain(verified.systemdVerify);
    expect(verified.problems).toEqual([]);
    expect(verified.ok).toBe(true);
  });

  it('validation rejects a tampered timer (missing persistence/randomization)', () => {
    const runnerPath = installRunner(projectRoot);
    installIntelTimer({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
      unitDirectory: unitDir,
      runCommand: recordingRunner().run,
    });
    const timerPath = join(unitDir, TIMER_NAME);
    writeFileSync(timerPath, readFileSync(timerPath, 'utf8').replace(/^Persistent=true$/m, 'Persistent=false'));
    const result = validateInstalledTimer({ unitDirectory: unitDir, checkSystemd: false });
    expect(result.ok).toBe(false);
    expect(result.problems).toContain('timer must set Persistent=true');
  });

  it('explicit enable and disable are the only mutation paths', () => {
    const enableRecorder = recordingRunner(() => ok());
    const enabled = enableIntelTimer({ runCommand: enableRecorder.run });
    expect(enabled.ok).toBe(true);
    expect(enableRecorder.calls).toEqual([
      { command: 'systemctl', args: ['--user', 'daemon-reload'] },
      { command: 'systemctl', args: ['--user', 'enable', '--now', TIMER_NAME] },
    ]);

    const disableRecorder = recordingRunner(() => ok());
    const disabled = disableIntelTimer({ runCommand: disableRecorder.run });
    expect(disabled.ok).toBe(true);
    expect(disableRecorder.calls).toEqual([
      { command: 'systemctl', args: ['--user', 'disable', '--now', TIMER_NAME] },
    ]);
  });

  it('status is read-only and reports the installed/disabled/active/next state', () => {
    const runnerPath = installRunner(projectRoot);
    installIntelTimer({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
      unitDirectory: unitDir,
      runCommand: recordingRunner().run,
    });
    const recorder = recordingRunner((command, args) => {
      const property = args.find((arg) => arg.startsWith('--property='))?.slice('--property='.length);
      if (property === 'UnitFileState') return ok('disabled');
      if (property === 'ActiveState') return ok('inactive');
      if (property === 'NextElapseUSecRealtime') return ok('n/a');
      if (property === 'LastTriggerUSec') return ok('n/a');
      return ok();
    });
    const status = timerStatus({ unitDirectory: unitDir, runCommand: recorder.run });
    expect(status).toMatchObject({
      serviceInstalled: true,
      timerInstalled: true,
      enabled: 'disabled',
      active: 'inactive',
    });
    const mutations = recorder.calls.filter(({ args }) =>
      args.some((arg) => ['enable', 'disable', 'start', 'stop', 'restart'].includes(arg)),
    );
    expect(mutations).toEqual([]);
  });

  it('uninstall removes only the two DESS unit files', () => {
    const runnerPath = installRunner(projectRoot);
    installIntelTimer({
      projectRoot: PROJECT_ROOT as string,
      nodeExecutable: process.execPath,
      runnerPath,
      unitDirectory: unitDir,
      runCommand: recordingRunner().run,
    });
    const unrelated = join(unitDir, 'unrelated.service');
    writeFileSync(unrelated, '[Unit]\nDescription=unrelated\n');
    const recorder = recordingRunner();
    const result = uninstallIntelTimer({ unitDirectory: unitDir, runCommand: recorder.run });
    expect(result.removed.sort()).toEqual([join(unitDir, SERVICE_NAME), join(unitDir, TIMER_NAME)].sort());
    expect(existsSync(join(unitDir, SERVICE_NAME))).toBe(false);
    expect(existsSync(join(unitDir, TIMER_NAME))).toBe(false);
    expect(existsSync(unrelated)).toBe(true);
    expect(recorder.calls).toEqual([
      { command: 'systemctl', args: ['--user', 'disable', '--now', TIMER_NAME] },
    ]);
  });
});

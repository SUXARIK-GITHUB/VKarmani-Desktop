import { expect, it, vi } from 'vitest';
import { RemnawaveClient } from '../src/services/remnawave';

const invoke = vi.hoisted(() => {
  const ipc = vi.fn();
  vi.stubGlobal('window', { __TAURI_INTERNALS__: { invoke: ipc }, setTimeout, clearTimeout });
  return ipc;
});

const runtime = {
  bridge: 'tauri', coreInstalled: true, tunnelActive: true, message: 'fixture', networkMode: 'proxy',
  runtimeId: 'session', configPath: 'fixture'
} as const;

it.each([
  ['runtime_status', true], ['runtime_status', false],
  ['read_runtime_log', true], ['read_runtime_log', false],
] as const)('does not republish a delayed %s after proxy enabled=%s', async (delayed, enabled) => {
  const client = new RemnawaveClient();
  let resolve!: () => void;
  let entered!: () => void;
  const barrier = new Promise<void>(ready => { entered = ready; });
  const held = new Promise<void>(ready => { resolve = ready; });
  let changed = false;
  invoke.mockClear().mockImplementation(async (command, args) => {
    if (command === 'set_system_proxy') {
      expect(args.enabled).toBe(enabled);
      changed = true;
      return { enabled };
    }
    const result = command === 'runtime_status'
      ? { ...runtime, runtimeRevision: changed ? 9 : 7, systemProxyEnabled: changed ? enabled : !enabled }
      : [changed ? 'new' : 'old'];
    if (command === delayed && !changed) {
      entered();
      await held;
    }
    return result;
  });
  const pending = client.loadRuntimeSnapshot();
  await barrier;
  expect((await client.applySystemProxy(enabled)).enabled).toBe(enabled);
  const refresh = client.loadRuntimeSnapshot();
  resolve();
  const snapshots = await Promise.all([pending, refresh]);
  for (const snapshot of snapshots) {
    expect(snapshot.runtime.runtimeRevision).toBe(9);
    expect(snapshot.proxyStatus.enabled).toBe(enabled);
    expect(snapshot.diagnostics.logLines).toContain('new');
    expect(snapshot.diagnostics.logLines).not.toContain('old');
  }
  expect(invoke.mock.calls.map(([command]) => command)).toEqual([
    'runtime_status', 'read_runtime_log', 'set_system_proxy', 'runtime_status', 'read_runtime_log'
  ]);
});

it('shares one concurrent snapshot if no proxy change occurred', async () => {
  const client = new RemnawaveClient();
  invoke.mockClear().mockImplementation(async command =>
    command === 'runtime_status' ? { ...runtime, systemProxyEnabled: false } : []);
  const [a, b] = await Promise.all([client.loadRuntimeSnapshot(), client.loadRuntimeSnapshot()]);
  expect(a).toBe(b);
  expect(invoke).toHaveBeenCalledTimes(2);
});

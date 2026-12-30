import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it, vi } from 'vitest';
import { tr } from '../src/i18n';
import { RemnawaveClient } from '../src/services/remnawave';

const invoke = vi.hoisted(() => {
  const ipc = vi.fn();
  vi.stubGlobal('window', { __TAURI_INTERNALS__: { invoke: ipc }, setTimeout, clearTimeout });
  return ipc;
});

const source = ts.createSourceFile('App.tsx', readFileSync('src/App.tsx', 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
function findAction(node: ts.Node): ts.FunctionDeclaration | undefined {
  if (ts.isFunctionDeclaration(node) && node.name?.text === 'handleRestartSystemProxy') return node;
  return ts.forEachChild(node, findAction);
}
const js = ts.transpileModule(findAction(source)!.getText(source), {
  compilerOptions: { target: ts.ScriptTarget.ES2020 }
}).outputText;
const status = { enabled: true, server: 'http=127.0.0.1:10809;https=127.0.0.1:10809', method: 'wininet-api' };

function fixture() {
  invoke.mockReset().mockResolvedValue(status);
  const bindings = {
    language: 'en', tr, remnawaveClient: new RemnawaveClient(),
    runtimeStatusRef: { current: { runtimeId: 'old', configPath: 'profile.json' } },
    proxyStatusRef: { current: { enabled: true } }, connectionStateRef: { current: 'connected' },
    connectionAttemptSeqRef: { current: 1 }, recoveryEpochRef: { current: 1 }, sleep: vi.fn(),
    runActionOnce: async (_: string, run: () => Promise<void>) => run(),
    setProxyStatus: vi.fn(), refreshDiagnosticsAndRuntime: vi.fn(),
    pushToast: vi.fn(), writeNativeRoutingLog: vi.fn()
  };
  const action: () => Promise<void> = new Function(
    ...Object.keys(bindings), js + '\nreturn handleRestartSystemProxy;'
  )(...Object.values(bindings));
  return { ...bindings, action };
}

it('tray restart sends one runtime-bound refresh through both bridges without disabling the active proxy', async () => {
  const ui = fixture();
  await ui.action();
  expect(invoke.mock.calls.map(([command, args]) => [command, args])).toEqual([['set_system_proxy', {
    enabled: true, expectedConfigPath: 'profile.json', expectedRuntimeId: 'old', refresh: true
  }]]);
  expect(ui.sleep).not.toHaveBeenCalled();
  expect(ui.setProxyStatus).toHaveBeenCalledExactlyOnceWith(status);
  expect(ui.pushToast).toHaveBeenCalledExactlyOnceWith('Proxy restarted.', 'success');
});

it.each(['runtimeId', 'configPath'] as const)('never falls back to enabling a proxy without %s', async key => {
  const ui = fixture();
  ui.runtimeStatusRef.current[key] = '';
  await ui.action();
  expect(invoke).not.toHaveBeenCalled();
  expect(ui.setProxyStatus).not.toHaveBeenCalled();
  expect(ui.pushToast).toHaveBeenCalledExactlyOnceWith('Failed to restart proxy.', 'error');
});

it.each(['replaced', 'disconnecting', 'recovery', 'new attempt', 'stale rejection'])('suppresses late restart completion after %s', async change => {
  const ui = fixture();
  invoke.mockImplementation(async () => {
    if (change === 'disconnecting') ui.connectionStateRef.current = 'disconnecting';
    else if (change === 'new attempt') ui.connectionAttemptSeqRef.current++;
    else if (change === 'recovery') ui.recoveryEpochRef.current++;
    else ui.runtimeStatusRef.current = { ...ui.runtimeStatusRef.current, runtimeId: 'new' };
    if (change === 'stale rejection') throw new Error('former owner');
    return status;
  });
  await ui.action();
  expect(invoke).toHaveBeenCalledTimes(1);
  expect(ui.setProxyStatus).not.toHaveBeenCalled();
  expect(ui.pushToast).not.toHaveBeenCalled();
  expect(ui.writeNativeRoutingLog).not.toHaveBeenCalled();
});

it.each(['notification', 'disabled', 'unknown', 'empty'])('does not claim restart success after %s failure', async failure => {
  const ui = fixture();
  if (failure === 'notification') invoke.mockRejectedValue('PROXY_OWNERSHIP_CHANGED');
  else if (failure === 'empty') invoke.mockResolvedValue(null);
  else invoke.mockResolvedValue({ ...status, enabled: failure === 'disabled' ? false : null });
  await ui.action();
  expect(ui.setProxyStatus).not.toHaveBeenCalled();
  expect(ui.writeNativeRoutingLog).not.toHaveBeenCalled();
  expect(ui.pushToast).toHaveBeenCalledExactlyOnceWith('Failed to restart proxy.', 'error');
  expect(ui.refreshDiagnosticsAndRuntime).toHaveBeenCalledTimes(1);
});

it('does not restart a disabled proxy', async () => {
  const ui = fixture();
  ui.proxyStatusRef.current.enabled = false;
  await ui.action();
  expect(invoke).not.toHaveBeenCalled();
  expect(ui.pushToast).toHaveBeenCalledExactlyOnceWith('System proxy is not active now.', 'info');
});

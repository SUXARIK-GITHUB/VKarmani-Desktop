import type { ComponentProps } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import { DiagnosticsTab } from '../src/components/DiagnosticsTab';
import { RemnawaveClient } from '../src/services/remnawave';
import { createSafeDiagnosticsPayload, type SafeDiagnosticsExportInput } from '../src/utils/diagnosticsExport';

const invoke = vi.hoisted(() => {
  const ipc = vi.fn();
  vi.stubGlobal('window', { __TAURI_INTERNALS__: { invoke: ipc }, setTimeout, clearTimeout });
  return ipc;
});
vi.mock('react', async original => ({
  ...await original<typeof import('react')>(),
  useState: () => ['network', vi.fn()]
}));

async function observe(flags: object) {
  const runtime = { bridge: 'tauri', launchMode: 'xray-sidecar', tunnelActive: true, networkMode: 'proxy', ...flags };
  invoke.mockImplementation(async command => {
    if (command === 'runtime_status') return runtime;
    if (command === 'read_runtime_log') return [];
    throw new Error(command);
  });
  return new RemnawaveClient().loadRuntimeSnapshot();
}

it.each([
  ['read error', { systemProxyEnabled: null, proxyAutoConfigUrl: null, proxyAutoDetect: false }, null, null, null],
  ['missing snapshot', {}, null, null, null],
  ['missing options', { systemProxyEnabled: false }, false, null, null],
  ['observed off', { systemProxyEnabled: false, proxyAutoConfigUrl: null, proxyAutoDetect: false }, false, false, false],
  ['PAC without manual proxy', { systemProxyEnabled: false, proxyAutoConfigUrl: 'https://pac.invalid/private', proxyAutoDetect: true }, false, true, true],
  ['manual proxy', { systemProxyEnabled: true, proxyServer: 'example.invalid:80', proxyAutoConfigUrl: null, proxyAutoDetect: false }, true, false, false],
] as const)('reports only observed WinINet settings: %s', async (_, flags, enabled, hasPac, autoDetect) => {
  const { runtime, diagnostics, proxyStatus } = await observe(flags);
  expect.soft(proxyStatus.enabled).toBe(enabled);
  if (enabled === null) {
    expect.soft(diagnostics.logLines.join(' ')).not.toContain('[proxy] выключен');
    expect.soft(diagnostics.dnsMode).not.toContain('proxy выключен');
  } else {
    expect.soft(diagnostics.logLines.join(' ')).toContain(enabled ? '[proxy] включён' : '[proxy] выключен');
  }
  const input = {
    runtimeStatus: runtime, proxyStatus, diagnostics, sessionHistory: [], nativeLogLines: [],
    settings: { routingExclusions: { domains: [], ips: [] } }, profileSyncInfo: {}, updateInfo: {}
  };
  const report = createSafeDiagnosticsPayload(input as unknown as SafeDiagnosticsExportInput);
  expect.soft(JSON.parse(report).proxy).toMatchObject({ enabled, hasPac, autoDetect });
  expect.soft(report).not.toContain('pac.invalid');
  for (const language of ['ru', 'en'] as const) {
    const props = { ...input, language } as unknown as ComponentProps<typeof DiagnosticsTab>;
    const html = renderToStaticMarkup(<DiagnosticsTab {...props} />);
    const ru = language === 'ru';
    const unknown = ru ? 'Не проверено' : 'Not verified';
    const label = (flag: boolean | null, yes: string, no: string) => flag === null ? unknown : flag ? yes : no;
    expect.soft(html).toContain('WinINet proxy</strong><span>' + label(enabled, ru ? 'Включён' : 'Enabled', ru ? 'Выключен' : 'Disabled') + '</span>');
    expect.soft(html).toContain('PAC</strong><span>' + label(hasPac, ru ? 'Настроен (URL скрыт)' : 'Configured (URL hidden)', ru ? 'Нет' : 'None') + '</span>');
    expect.soft(html).toContain('Autodetect</strong><span>' + label(autoDetect, ru ? 'Да' : 'Yes', ru ? 'Нет' : 'No') + '</span>');
    expect.soft(html).not.toContain('pac.invalid');
  }
});

it('retains TUN diagnostics and runtime exit when the WinINet read fails', async () => {
  const tunnel = { networkMode: 'tun', tunnelActive: false, lastExitCode: 23 };
  const known = await observe({ ...tunnel, systemProxyEnabled: false });
  const unknown = await observe({ ...tunnel, systemProxyEnabled: null });
  expect(unknown.runtime).toMatchObject(tunnel);
  expect(unknown.diagnostics.dnsMode).toBe(known.diagnostics.dnsMode);
});

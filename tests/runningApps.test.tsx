import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it, vi } from 'vitest';
import { SplitTunnelModal } from '../src/components/SplitTunnelModal';
import type { RunningAppInfo } from '../src/types/vpn';

const noop = () => {};

// Exercise the real handlers in a server render, without opening a native window.
function clickProcess(app: RunningAppInfo, draft = '', loading = false) {
  const add = vi.fn(() => true);
  let clicked = false;
  let disabled = false;
  let input = '';
  function Scenario() {
    const tree = SplitTunnelModal({
      open: true, language: 'en', entries: [], runningApps: [app], isLoadingApps: loading,
      tunnelMode: 'tun', tunRoutingMode: 'all', onAddEntry: add, onChangePolicy: noop,
      onClose: noop, onToggleEntry: noop, onRemoveEntry: noop, onPickExecutable: noop,
      onTunRoutingModeChange: noop, onRefreshRunningApps: noop,
    });
    const buttons: React.AllHTMLAttributes<HTMLElement>[] = [];
    const inputs: React.AllHTMLAttributes<HTMLElement>[] = [];
    function collect(node: React.ReactNode) {
      if (!React.isValidElement<React.AllHTMLAttributes<HTMLElement>>(node)) return;
      if (node.type === 'button' && node.props.className === 'running-app-row') buttons.push(node.props);
      if (node.type === 'input' && node.props.placeholder?.includes('chrome.exe')) inputs.push(node.props);
      React.Children.forEach(node.props.children, collect);
    }
    collect(tree);
    expect(buttons).toHaveLength(1);
    expect(inputs).toHaveLength(1);
    input = String(inputs[0].value);
    if (!clicked) {
      clicked = true;
      disabled = Boolean(buttons[0].disabled);
      // A pending keystroke must survive even when the row handler has a stale closure.
      if (draft) inputs[0].onChange!({ target: { value: draft } } as React.ChangeEvent<HTMLInputElement>);
      if (!disabled) buttons[0].onClick!({} as React.MouseEvent<HTMLButtonElement>);
    }
    return tree;
  }
  renderToStaticMarkup(<Scenario />);
  return { add, disabled, input };
}

it('uses the exact running image even for shared updater names', () => {
  for (const path of ['C:/Программы, Team/Update.exe', 'C:/Other/Update.exe', 'D:/Tools.exe Team/Update.exe', 'C:\\Программы\\Update.exe']) {
    const row = clickProcess({ pid: 7, name: 'UPDATE.EXE', path });
    expect(row.disabled).toBe(false);
    expect(row.add).toHaveBeenCalledWith('app', path, 'VPN');
  }
  expect(clickProcess({ pid: 7, name: 'Update.exe', path: 'D:/Other/Update.exe' }, '', true).disabled).toBe(true);
});

it('stages a pathless name for explicit addition without losing pending manual input', () => {
  for (const name of ['Update.exe', 'Discord.exe', 'Мой, клиент.exe']) {
    for (const draft of ['', 'C:/My unfinished']) {
      const row = clickProcess({ pid: 8, name }, draft);
      expect(row.add).not.toHaveBeenCalled();
      expect(row.input).toBe(draft || name);
    }
  }
});

it.each([
  { pid: 0, name: 'Discord.exe', path: 'C:/Discord.exe' },
  { pid: 4294967297, name: 'Discord.exe' },
  { pid: 9, name: 'Discord.exe', path: 'C:/Other.exe' },
  { pid: 10, name: 'Discord.exe', path: 'C:/\uFFFD/Discord.exe' },
  { pid: 11, name: 'Update.exe', path: 'Update.exe' },
  { pid: 12, name: 'updater.node' },
  { pid: 13, name: 'Update.exe --processStart Discord.exe' },
  { pid: 14, name: 'Discord.exe', path: 'C:/Wrong/../Discord.exe' },
  { pid: 15, name: 'Discord.exe', path: 'C:/Discord.exe --flag Discord.exe' },
])('does not stage or add an invalid running image $pid', app => {
  const row = clickProcess(app);
  expect(row.disabled).toBe(true);
  expect(row.add).not.toHaveBeenCalled();
  expect(row.input).toBe('');
});

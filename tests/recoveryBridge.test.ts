import { beforeEach, expect, it, vi } from 'vitest';
import auto from './fixtures/xray/auto.json';
import { parseXrayJsonSubscriptionToServers as parse } from '../src/services/remnawave/subscriptionParser';

const bridge = vi.hoisted(() => {
  vi.stubGlobal('window', { __TAURI_INTERNALS__: {}, setTimeout, clearTimeout });
  return { invoke: vi.fn(), flush: vi.fn() };
});
vi.mock('@tauri-apps/api/core', () => ({ invoke: bridge.invoke }));
vi.mock('../src/services/storage', () => ({ flushPersistentWrites: bridge.flush }));
import { remnawaveClient } from '../src/services/remnawave';

const [profile] = parse(JSON.stringify(auto));
const after = { operationId: 7, revision: 31, attemptId: '00000000-0000-4000-8000-000000000001' };
const id = '00000000-0000-4000-8000-000000000002';

beforeEach(() => {
  vi.resetAllMocks();
  bridge.flush.mockResolvedValue(undefined);
  bridge.invoke.mockRejectedValue(new Error('CONNECT_SUPERSEDED'));
});

it.each([{ id }, { id, after }, undefined])('preserves the exact admission guard through IPC', async connectAttempt => {
  await expect(remnawaveClient.connect(profile, { reconnect: true, connectAttempt })).rejects.toThrow('CONNECT_SUPERSEDED');
  expect(bridge.invoke).toHaveBeenCalledOnce();
  const [command, args] = bridge.invoke.mock.calls[0];
  expect(command).toBe('request_connect');
  if (connectAttempt) expect(args.connectAttempt).toStrictEqual(connectAttempt);
  else expect(args).not.toHaveProperty('connectAttempt');
});

it('never dispatches a guarded recovery when saving fails', async () => {
  bridge.flush.mockRejectedValue(new Error('STATE_WRITE_PENDING'));
  await expect(remnawaveClient.connect(profile, { connectAttempt: { id, after } })).rejects.toThrow('STATE_WRITE_PENDING');
  expect(bridge.invoke).not.toHaveBeenCalled();
});

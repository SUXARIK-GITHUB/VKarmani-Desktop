import { createRequire } from 'node:module';
import { describe, expect, it } from 'vitest';

const { run, idle, active, hasCancellation } = createRequire(import.meta.url)('./reconnectQueue.cjs');
const failed = 'XRAY_RUNTIME_EXITED: synthetic';
const occupied = 'Локальные порты VKarmani уже заняты: 127.0.0.1:10808';
const busy = 'Runtime уже выполняет другое действие (connect). Повторите позже.';
const preserved = { ...active, runtimeRevision: 15, xrayPid: 77, runtimeId: 'other' };

it.each(['tun', 'proxy'])('honors one immediate Connect after %s disconnect with a slow IP lookup', async from => {
  const result = await run({ from, reconnectOnIdle: true });
  expect(result.trace).toContainEqual(expect.objectContaining({ what: 'before-ip', dispatched: 1 }));
  expect(result).toMatchObject({ calls: [`A-${from}`], stops: 1, state: 'connected', actualMode: from, pid: 42 });
});

describe('Latest explicit intent during an in-flight switch', () => {
  it('applies the original mode when explicitly reselected during a switch', async () => {
    const result = await run({ at: 'connect1', action: 'proxy' });
    expect(result).toMatchObject({ calls: ['A-tun', 'A-proxy'], preference: 'proxy', actualMode: 'proxy' });
  });

  it('cancels the queued choice when the user confirms the current server', async () => {
    expect(await run({ unmanaged: true })).toMatchObject({ calls: [], selected: 'A' });
    expect(await run({ at: 'connect1', action: 'B-then-A' })).toMatchObject({ calls: ['A-tun'], selected: 'A' });
  });

  it('executes A → B → A when B has not yet been published', async () => {
    const result = await run({ server: true, at: 'sleep30', action: 'serverA' });
    expect(result).toMatchObject({ calls: ['B-proxy', 'A-proxy'], selected: 'A' });
  });

  it('supersedes queued selections before the timer fires and while catalog lookup waits', async () => {
    const start = { server: true, at: 'sleep30', action: 'serverA' };
    expect((await run({ ...start, after: 'B' })).calls).toEqual(['B-proxy']);
    expect((await run({ ...start, after: 'C' })).calls).toEqual(['B-proxy', 'C-proxy']);
    expect((await run({ ...start, queueLookup: true })).calls).toEqual(['B-proxy']);
    expect((await run({ ...start, action: 'serverC', after: 'B' })).calls).toEqual(['B-proxy']);
  });

  it('rolls C back to the confirmed B and never falls back to stale A if B is lost', async () => {
    const start = { server: true, at: 'sleep30', action: 'serverC', fail: [null, failed] };
    expect(await run(start)).toMatchObject({ calls: ['B-proxy', 'C-proxy', 'B-proxy'], selected: 'B' });
    expect(await run({ ...start, loseB: true })).toMatchObject({ calls: ['B-proxy', 'C-proxy'], state: 'idle' });
  });

  it('keeps a queued C when a failed attempt observes the old server still alive', async () => {
    const result = await run({ server: true, at: 'read1', action: 'serverC', fail: [busy], snapshot: preserved });
    expect(result).toMatchObject({ calls: ['B-proxy', 'C-proxy'], selected: 'C' });
  });

  it('does not reconnect after an explicit stop during mode change or retry', async () => {
    const stop = { at: 'connect1', action: 'stop', fail: [failed] };
    expect(await run(stop)).toMatchObject({ calls: ['A-tun'], pending: false, state: 'idle' });
    if (!hasCancellation) expect((await run({ ...stop, at: 'sleep120' })).calls).toEqual(['A-tun']);
    const retry = { server: true, action: 'stop', fail: [occupied] };
    for (const at of ['sleep550', 'read1']) {
      expect(await run({ ...retry, at })).toMatchObject({ calls: ['B-proxy'], state: 'idle' });
    }
  });
});

describe('Native readback before retry and rollback', () => {
  it('keeps both successful recovery branches available after confirmed cleanup', async () => {
    expect((await run({ server: true, fail: [failed] })).calls).toEqual(['B-proxy', 'A-proxy']);
    expect((await run({ server: true, fail: [occupied] })).calls).toEqual(['B-proxy', 'B-proxy']);
  });

  it.each([
    ['unavailable service', null],
    ['new running owner', preserved],
    ['operation still active', { ...idle, operation: { id: 8, kind: 'disconnect' } }],
    ['degraded listener', { ...idle, runtimeId: 'retained', xrayPid: 77, localListenersReady: false }],
    ['WinINet journal', { ...idle, proxyOwnership: 'restored-pending-journal' }],
    ['route ownership unknown', { ...idle, routeOwnership: 'unavailable' }],
    ['unobserved cleanup', { ...idle, ownedRoutes: [{}] }],
    ['stale revision', { ...idle, runtimeRevision: active.runtimeRevision }],
    ['cancelled operation', { ...idle, lastOperation: { kind: 'connect', id: 8, outcome: 'cancelled' } }]
  ])('refuses another launch after %s', async (_label, snapshot) => {
    for (const error of [failed, busy]) {
      const result = await run({ server: true, fail: [error], snapshot });
      expect(result).toMatchObject({ calls: ['B-proxy'], stops: 0 });
    }
  });
});

describe('Only the observed failed attempt can authorize a replacement', () => {
  it.each([{ foreign: true }, { untagged: true }])('refuses another or an untagged failure', async override => {
    for (const error of [failed, occupied]) {
      const result = await run({ server: true, fail: [error], ...override });
      expect(result.calls).toEqual(['B-proxy']);
    }
    const mode = await run({ fail: [failed], ...override });
    expect(mode.calls).toEqual(['A-tun']);
  });

  it('links each retry and rollback to its own failed predecessor', async () => {
    const result = await run({ server: true, fail: [occupied, occupied, failed] });
    expect(result.calls).toEqual(['B-proxy', 'B-proxy', 'B-proxy', 'A-proxy']);
    expect(result.sleeps).toEqual([30, 550, 1250]);
    expect(result.attempts[0].after).toBeUndefined();
    expect(new Set(result.attempts.map((v: { id: string }) => v.id)).size).toBe(4);
    for (let i = 1; i < 4; i++) {
      expect(result.attempts[i].after).toEqual({
        operationId: i + 1, revision: 3 * (i + 1), attemptId: result.attempts[i - 1].id
      });
    }
  });

  it('reconciles an exact new owner when native supersedes a recovery at dispatch', async () => {
    for (const error of [failed, occupied]) {
      const result = await run({ server: true, fail: [error], newOwnerAtDispatch: true });
      expect(result).toMatchObject({ state: 'connected', selected: 'C', pid: 77, stops: 0 });
      expect(result.attempts).toHaveLength(2);
      expect(result.attempts[1].after.attemptId).toBe(result.attempts[0].id);
    }
    const mode = await run({ fail: [failed], newOwnerAtDispatch: true });
    expect(mode).toMatchObject({ state: 'connected', pid: 77 });
  });

  it('does not delay a busy admission that never obtained a lease', async () => {
    const result = await run({ server: true, fail: [busy], untagged: true });
    expect(result.calls).toEqual(['B-proxy']);
    expect(result.sleeps).toEqual([30]);
  });
});

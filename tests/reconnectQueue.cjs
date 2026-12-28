'use strict';
// Exercise the actual handlers with an in-memory service and controlled await points. Never import App or its native bridge.
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm'), assert = require('node:assert/strict');
const root = process.cwd();
const appfile = path.join(root, 'src/App.tsx');
const ts = require('typescript');
const hasCancellation = fs.readFileSync(appfile, 'utf8').includes('function reconcileCancelledConnection(');
function take(file, names) {
  const source = ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
  assert.equal(source.parseDiagnostics.length, 0);
  const out = [];
  function walk(n) {
    if (ts.isFunctionDeclaration(n) && names.includes(n.name?.text))
      out.push(n);
    ts.forEachChild(n, walk);
  }
  walk(source);
  assert.deepEqual(out.map(n => n.name.text).sort(), [...names].sort());
  return out.map(n => n.getText(source).replace(/^export /, '')).join('\n');
}
const hasRecoveryGuard = fs.readFileSync(appfile, 'utf8').includes('function canRecoverRuntime(');
const handlers = ['getConnectedRuntimeServerId', 'getConnectedRuntimeServer', 'handleSelectServer', ...(hasCancellation ? ['resolveSwitchTarget'] : []), ...(hasRecoveryGuard ? ['canRecoverRuntime', 'nextConnectAttempt'] : []), 'refreshDiagnosticsAndRuntime', 'handleTunnelModeChange', 'flushPendingConnectionActions', 'isConnectionActionBusy', 'handleReconnectToServer',
  'handleConnectionToggle', 'hasPendingConnectionActions', 'clearPendingConnectionQueue', 'updateTunnelModePreference',
  'isConnectionAttemptCurrent', 'nextConnectionAttemptId', 'isNativeConnectStillRunningError', 'isTransientReconnectStartError',
  'beginManagedReconnect', 'finishManagedReconnect', ...(hasCancellation ? ['labIntent', 'reconcileCancelledConnection'] : [])];
const code = take(appfile, handlers) + '\n' + take(path.join(root, 'src/utils/serverIdentity.ts'), ['resolveServerReference', 'resolveConnectedProfile', 'isVpnServerLike']) + '\n' + take(path.join(root, 'src/utils/runtimeSnapshot.ts'), ['connectionFailureState', 'acceptRuntimeSnapshot']) + '\n' +
  take(path.join(root, 'src/services/connectionGuards.ts'), ['getRuntimePreparedServerFingerprint', 'getRuntimePreparedServerId',
    'runtimeConfirmsTargetServer', 'assertNativeRuntimeServerMatches']);
const exported = ['handleSelectServer', 'handleTunnelModeChange', 'handleConnectionToggle', 'handleReconnectToServer', 'flushPendingConnectionActions'];
// Vite's trial flag is absent in both ordinary, non-lab fixtures.
const js = ts.transpileModule(code.replaceAll('import.meta.env.VITE_VKARMANI_LAB_TRIAL', "'0'"), { compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }, reportDiagnostics: true });
assert.equal(js.diagnostics?.length || 0, 0);
const script = new vm.Script('"use strict";\n' + js.outputText + '\n({' + exported.join(',') + '});');
const ref = current => ({ current });
const wire = require('./fixtures/runtimeWire.json');
const idle = { bridge: 'tauri', nativeInstanceId: 'host', ...wire[1],
  tunnelActive: false, operation: null, xrayPid: null, runtimeId: null, runtimeConfigHash: null };
const active = { ...idle, ...wire[0], tunnelActive: true, xrayPid: 41, runtimeId: 'r1', lastPreparedServerId: 'A',
  lastPreparedServerFingerprint: 'fpA', localListenersReady: true, networkMode: 'proxy' };
const server = id => ({ id, country: id, city: id, protocol: 'VLESS', runtimeTemplate: {} });
const A = server('A'), B = server('B'), C = server('C');
const noop = () => { };
function setup(test) {
  const state = ref('connected'), lock = ref(false), pending = ref(false), mode = ref(null), attempt = ref(0);
  const settings = ref({ tunnelMode: test.from ?? 'proxy', tunRoutingMode: 'all', useSystemProxy: true });
  const trace = [], calls = [], failures = [], errors = [];
  let runtime = { ...active, networkMode: settings.current.tunnelMode }, ordinal = 0, stops = 0, phase, seq = 0, reads = 0;
  const event = (what, extra = {}) => trace.push({ seq: ++seq, operationId: attempt.current, runtimeId: runtime?.runtimeId ?? null,
    owner: runtime?.xrayPid ?? null, state: state.current, mode: settings.current.tunnelMode, queue: mode.current, stop: pending.current, what, ...extra });
  let api;
  let opseq = 0;
  function nextFields(outcome, kind = 'connect') {
    ++opseq;
    const base = wire[opseq] ?? { runtimeRevision: 3 * (1 + opseq), lastOperation: { id: 1 + opseq } };
    if (outcome === base.lastOperation.outcome && kind === base.lastOperation.kind)
      return base;
    return { ...base, lastOperation: { ...base.lastOperation, kind, outcome } };
  }
  async function trigger(point) {
    if (phase || point !== test.at)
      return;
    phase = point;
    event('user-' + test.action);
    if (test.action === 'stop')
      await api.handleConnectionToggle();
    else if (test.action === 'B-then-A') {
      await api.handleSelectServer('B');
      await api.handleSelectServer('A');
    }
    else if (test.action.startsWith('server'))
      await api.handleSelectServer(test.action.slice(-1));
    else
      await api.handleTunnelModeChange(test.action);
  }
  let serial = 0;
  const attempts = [], sleeps = [];
  const b = { crypto: { randomUUID: () => '00000000-0000-4000-8000-' + String(++serial).padStart(12, '0') },
    connectionStateRef: state, connectionActionLock: lock, pendingDisconnectAfterBusyRef: pending, pendingTunnelModeRef: mode,
    connectionAttemptSeqRef: attempt, runtimeStatusRef: ref(runtime), mounted: ref(true), pendingIpStackRef: ref(null),
    pendingServerSwitchRef: ref(null), pendingSplitTunnelReconnectRef: ref(false), connectionQueueFlushRunning: ref(false),
    settingsRef: settings, splitTunnelEntriesRef: ref([]), proxyStatusRef: ref({ enabled: false }), managedReconnectRef: ref(null),
    runtimeStopIgnoreUntilRef: ref(0), vpnIpProbeSeqRef: ref(0), postConnectProbeSeqRef: ref(0), activeRuntimeProfileRef: ref(A),
    selectedServerIdRef: ref('A'), connectedServerIdRef: ref('A'), serversRef: ref([A, B, C]), recoveryEpochRef: ref(1), lastRuntimeTunnelActive: ref(true),
    lostRuntimePollCount: ref(0), ownerTunDisabledReason: '', language: 'en', selectedServer: A, isTauriRuntime: true,
    serverChoiceSeqRef: ref(0), resolveServerForConnection: async (v) => { if (test.queueLookup && v.id === 'A')
      await api.handleSelectServer('B'); return v; },
    getServerById: id => b.serversRef.current.find(s => s.id === id), isTunProcessRoutingBlocked: () => !!test.block, tunProcessRoutingBlockMessage: () => 'blocked',
    tr: (_lang, _ru, en) => en, setConnectionStateSafe: s => { state.current = s; event('ui-' + s); },
    normalizeNativeError: x => { if (x?.name !== 'Error')
      throw x; return x; },
    buildServerRuntimeFingerprint: s => 'fp' + s.id, shouldUseSystemProxy: m => m === 'proxy',
    recordCriticalFailure: k => failures.push(k), setErrorText: s => { if (s)
      errors.push(s); },
    setRuntimeStatus: v => { b.runtimeStatusRef.current = typeof v === 'function' ? v(b.runtimeStatusRef.current) : v; },
    setSettings: () => event('preference'), pushToast: (_s, level) => event('toast-' + level),
    manualRefreshInFlight: ref(false), snapshotRefreshQueued: ref(false), snapshotRetryTimer: ref(), setDiagnostics: noop,
    window: { clearTimeout: noop, setTimeout: () => { throw new Error('unexpected timer'); } },
    sleep: async (ms) => { sleeps.push(ms); await trigger('sleep' + ms); },
    remnawaveClient: {
      async loadRuntimeSnapshot() {
        reads++;
        event('read', { proxy: runtime?.proxyOwnership, routes: runtime?.routeOwnership });
        await trigger('read' + reads);
        if (!runtime)
          throw new Error('SNAPSHOT_FAILED');
        return { runtime };
      },
      async disconnect() { stops++; event('disconnect'); runtime = { ...idle, ...nextFields('completed', 'disconnect') }; event('stop-complete'); },
      async connect(s, o) {
        const i = ++ordinal;
        attempts.push(o.connectAttempt);
        calls.push(s.id + '-' + o.tunnelMode);
        event('connect', { server: s.id, requested: o.tunnelMode });
        await trigger('connect' + i);
        if (test.newOwnerAtDispatch && i === 2) {
          runtime = { ...active, lastPreparedServerId: 'C', lastPreparedServerFingerprint: 'fpC',
            runtimeId: 'r3', xrayPid: 77, runtimeRevision: 22 };
          throw new Error('CONNECT_SUPERSEDED');
        }
        if (test.fail?.[i - 1]) {
          runtime = test.snapshot === undefined ? { ...idle, ...nextFields('failed') } : test.snapshot;
          if (runtime?.lastOperation) {
            const attemptId = test.foreign ? '00000000-0000-4000-8000-999999999999'
              : test.untagged ? undefined : o.connectAttempt?.id;
            runtime = { ...runtime, lastOperation: { ...runtime.lastOperation, attemptId } };
          }
          event('failed-connect');
          throw new Error(test.fail[i - 1]);
        }
        runtime = { ...active, networkMode: o.tunnelMode, localListenersReady: true, tunRoutesReady: true, tunAdapterReady: true,
          xrayPid: 41 + i, runtimeId: 'r' + (1 + i), ...nextFields('completed'), lastPreparedServerId: s.id, lastPreparedServerFingerprint: 'fp' + s.id };
        event('connected');
        return { runtime };
      }
    } };
  for (const name of ['writeNativeInterfaceLog', 'writeNativeRoutingLog', 'setVpnIpObservation', 'setVpnExternalIp',
    'setConnectivityProbe', 'setSessionDuration', 'setConnectedServerId', 'setSelectedServerId', 'setProxyStatus',
    'setPreviewVpnIp', 'runPostConnectProbe', 'scheduleVpnIpRefreshForServer', 'scheduleConnectionQueueFlush', 'invalidateConnectionProbes',
    'refreshPrimaryExternalIp'])
    b[name] = noop;
  api = script.runInNewContext(b, { codeGeneration: { strings: false, wasm: false } });
  return async () => {
    event('initial');
    if (test.reconnectOnIdle) {
      let release;
      const slowIp = new Promise(resolve => { release = resolve; });
      b.refreshPrimaryExternalIp = () => slowIp;
      const disconnect = api.handleConnectionToggle();
      // One real UI turn after stop, while the public IP lookup is still pending.
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(state.current, 'idle');
      const connect = api.handleConnectionToggle();
      await new Promise(resolve => setImmediate(resolve));
      event('before-ip', { dispatched: calls.length });
      release();
      await Promise.all([disconnect, connect]);
    }
    else if (test.unmanaged) {
      lock.current = true;
      state.current = 'connecting';
      await api.handleSelectServer('B');
      await api.handleSelectServer('A');
      state.current = 'connected';
      lock.current = false;
    }
    else if (test.server)
      await api.handleReconnectToServer(B, A);
    else
      await api.handleTunnelModeChange(test.to ?? 'tun');
    if (test.after)
      await api.handleSelectServer(test.after);
    if (test.loseB) {
      b.activeRuntimeProfileRef.current = null;
      b.serversRef.current = [A, C];
    }
    await trigger('after');
    for (let i = 0; i < 3 && (pending.current || mode.current || b.pendingServerSwitchRef.current); i++)
      await api.flushPendingConnectionActions();
    event('end');
    if (test.at)
      assert.equal(phase, test.at);
    if (test.server && test.fail)
      assert.ok(reads > 0, 'missing runtime readback');
    assert.ok(!lock.current && !b.connectionQueueFlushRunning.current, 'released action lock');
    assert.equal(b.pendingServerSwitchRef.current, null);
    assert.equal(b.pendingIpStackRef.current, null);
    for (const k of errors)
      assert.ok(!k.includes('not defined') && !k.includes('is not a function'), k);
    const actual = { calls, stops, reads, selected: b.selectedServerIdRef.current, state: state.current, preference: settings.current.tunnelMode, actualMode: runtime?.networkMode ?? null,
      pid: runtime?.xrayPid ?? null, pending: pending.current, queued: mode.current, failures };
    return { ...actual, trace, attempts, sleeps };
  };
}
module.exports = { run: test => setup(test)(), idle, active, hasCancellation };

import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import { tr } from '../i18n';
import { getServerPingEndpoint, pingNativeServer, writeNativeInterfaceLog, writeNativeRoutingLog } from '../services/runtime';
import { applyPingBatch, hasPingCapacity, onPingCapacity, PING_BATCH_TIMEOUT_MS, runPingBatch } from '../utils/pingBatch';
import { EMPTY_PING_PROGRESS, type PingProgressState } from '../types/appState';
import type { AppSettings, ConnectivityProbe, ConnectionState, RuntimeStatus, ToastItem, VpnServer } from '../types/vpn';

interface UsePingManagerArgs {
  servers: VpnServer[];
  setServers: Dispatch<SetStateAction<VpnServer[]>>;
  connectionState: ConnectionState;
  selectedServerId: string;
  connectedServerId: string;
  runtimeStatus: RuntimeStatus;
  language: AppSettings['language'];
  setConnectivityProbe: (probe: ConnectivityProbe | null) => void;
  pushToast: (title: string, tone: ToastItem['tone']) => void;
  refreshDiagnosticsAndRuntime: () => Promise<RuntimeStatus | null>;
  onMeasurementsCommitted?: (servers: VpnServer[], snapshot: VpnServer[]) => boolean | void;
}

interface PingOptions {
  silent?: boolean;
  reason?: string;
}

export function usePingManager({
  servers,
  setServers,
  connectionState,
  selectedServerId,
  connectedServerId,
  runtimeStatus,
  language,
  setConnectivityProbe,
  pushToast,
  refreshDiagnosticsAndRuntime,
  onMeasurementsCommitted
}: UsePingManagerArgs) {
  const [isCheckingPing, setIsCheckingPing] = useState(false);
  const [pingProgress, setPingProgress] = useState<PingProgressState>(EMPTY_PING_PROGRESS);
  const [checkingPingServerIds, setCheckingPingServerIds] = useState<string[]>([]);

  const serversRef = useRef(servers);
  const connectionStateRef = useRef(connectionState);
  const selectedServerIdRef = useRef(selectedServerId);
  const connectedServerIdRef = useRef(connectedServerId);
  const runtimeStatusRef = useRef(runtimeStatus);
  const languageRef = useRef(language);
  const runIdRef = useRef(0);
  const autoRunIdRef = useRef(0);
  const inFlightRef = useRef(false);
  const pauseRef = useRef<{ wait: Promise<void>; resume: () => void } | null>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const autoTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);
  const pendingFullReasonRef = useRef<string | null>(null);
  const drainFullRef = useRef<() => void>(() => {});
  const onMeasurementsRef = useRef(onMeasurementsCommitted);
  useEffect(() => { onMeasurementsRef.current = onMeasurementsCommitted; }, [onMeasurementsCommitted]);

  useLayoutEffect(() => {
    serversRef.current = servers;
  }, [servers]);

  useLayoutEffect(() => {
    connectionStateRef.current = connectionState;
  }, [connectionState]);

  useLayoutEffect(() => {
    selectedServerIdRef.current = selectedServerId;
  }, [selectedServerId]);

  useLayoutEffect(() => {
    connectedServerIdRef.current = connectedServerId;
  }, [connectedServerId]);

  useLayoutEffect(() => {
    runtimeStatusRef.current = runtimeStatus;
  }, [runtimeStatus]);

  useEffect(() => {
    languageRef.current = language;
  }, [language]);

  const getPingableServers = useCallback(() => {
    // Проверяем все серверы с endpoint. Менеджер пинга не выбирает сервер,
    // не переключает VPN и не блокирует reconnect — он только обновляет latency.
    return serversRef.current.filter((server) => server.runtimeTemplate?.profileKind === 'auto' || Boolean(getServerPingEndpoint(server)));
  }, []);

  const cancelPing = useCallback(() => {
    runIdRef.current++;
    autoRunIdRef.current++;
    controllerRef.current?.abort();
    if (autoTimerRef.current !== null) clearTimeout(autoTimerRef.current);
    autoTimerRef.current = null;
    pendingFullReasonRef.current = null;
    pauseRef.current?.resume();
    pauseRef.current = null;
    // Drop cancelled progress now. Started IPC calls keep their own slots.
    if (mountedRef.current) {
      setIsCheckingPing(false); setCheckingPingServerIds([]); setPingProgress(EMPTY_PING_PROGRESS);
    }
  }, []);

  const refreshPing = useCallback(async (options: PingOptions = {}) => {
    if (inFlightRef.current) {
      // Coalesce a retry while the cancelled batch drains, including after a failed sync.
      if (controllerRef.current?.signal.aborted) pendingFullReasonRef.current ??= options.reason ?? 'manual';
      return;
    }
    if (runtimeStatusRef.current.operation || connectionStateRef.current === 'connecting'
        || connectionStateRef.current === 'disconnecting' || !hasPingCapacity()) {
      pendingFullReasonRef.current ??= options.reason ?? 'manual';
      return;
    }
    const snapshot = serversRef.current;
    const runtimeAtStart = runtimeStatusRef.current.runtimeId;
    const activeId = connectionStateRef.current === 'connected'
      ? connectedServerIdRef.current || runtimeStatusRef.current.lastPreparedServerId || selectedServerIdRef.current : selectedServerIdRef.current;
    const targets = getPingableServers();
    if (!targets.length) return;
    pendingFullReasonRef.current = null;
    if (autoTimerRef.current !== null) clearTimeout(autoTimerRef.current);
    autoTimerRef.current = null;
    const runId = ++runIdRef.current;
    const controller = new AbortController(); controllerRef.current = controller;
    // Expiry closes admission, explicit cancellation invalidates the batch.
    let expired = false;
    const deadline = setTimeout(() => {
      expired = true;
      pauseRef.current?.resume();
    }, PING_BATCH_TIMEOUT_MS);

    inFlightRef.current = true;
    setIsCheckingPing(true);
    // One checking state for every target; retain previous latency until the batch
    // completes so optional ping sorting cannot jump on individual completions.
    setCheckingPingServerIds(targets.map(server => server.id));
    setPingProgress({ active: true, total: targets.length, completed: 0, success: 0, failed: 0 });
    void writeNativeInterfaceLog(`Ping batch started: ${targets.length}.`, options.reason ?? 'manual');
    try {
      const batch = await runPingBatch(targets, pingNativeServer, controller.signal, completed => {
        if (runIdRef.current === runId && mountedRef.current) setPingProgress({ active: true, total: targets.length, completed, success: 0, failed: 0 });
      }, () => pauseRef.current?.wait, () => expired);
      if (runIdRef.current !== runId || controller.signal.aborted || !mountedRef.current || serversRef.current !== snapshot) return;
      const measured = applyPingBatch(snapshot, snapshot, batch);
      if (measured !== snapshot) {
        if (onMeasurementsRef.current?.(measured, snapshot) === false) return;
        serversRef.current = measured;
        setServers(measured);
      }
      const probe = batch.results.find(result => result.id === activeId && result.status !== 'not-measured')?.probe;
      const currentId = connectionStateRef.current === 'connected'
        ? connectedServerIdRef.current || runtimeStatusRef.current.lastPreparedServerId || selectedServerIdRef.current : selectedServerIdRef.current;
      if (probe && activeId === currentId && runtimeAtStart === runtimeStatusRef.current.runtimeId
          && !runtimeStatusRef.current.operation) setConnectivityProbe(probe);
      void writeNativeRoutingLog('Ping batch complete.', `total=${targets.length}; success=${batch.success}; timeout=${batch.timeout}; unreachable=${batch.unreachable}; cancelled=${batch.cancelled}; durationMs=${Math.round(batch.durationMs)}`);
      if (measured !== snapshot) void refreshDiagnosticsAndRuntime();
      if (!options.silent) pushToast(tr(languageRef.current,
        `Пинг: ${batch.success}/${targets.length}; timeout: ${batch.timeout}; недоступны: ${batch.unreachable}; ${Math.round(batch.durationMs)} мс.`,
        `Ping: ${batch.success}/${targets.length}; timeout: ${batch.timeout}; unreachable: ${batch.unreachable}; ${Math.round(batch.durationMs)} ms.`), batch.success ? 'success' : 'info');
    } finally {
      clearTimeout(deadline);
      if (controllerRef.current === controller) {
        inFlightRef.current = false; controllerRef.current = null;
        if (mountedRef.current) {
          setIsCheckingPing(false); setCheckingPingServerIds([]); setPingProgress(EMPTY_PING_PROGRESS);
          drainFullRef.current();
        }
      }
    }
  }, [getPingableServers, pushToast, refreshDiagnosticsAndRuntime, setConnectivityProbe, setServers]);

  const scheduleAutoPing = useCallback((reason = 'auto-main-refresh', delayMs = 450) => {
    pendingFullReasonRef.current = reason;
    const runId = autoRunIdRef.current + 1;
    autoRunIdRef.current = runId;

    if (autoTimerRef.current !== null) clearTimeout(autoTimerRef.current);
    autoTimerRef.current = setTimeout(() => {
      autoTimerRef.current = null;
      if (!mountedRef.current || autoRunIdRef.current !== runId || inFlightRef.current || !serversRef.current.length) {
        return;
      }

      void writeNativeInterfaceLog('Автоматическая проверка пинга запланирована.', reason);
      const pending = pendingFullReasonRef.current;
      if (pending) void refreshPing({ silent: true, reason: pending });
    }, delayMs);
  }, [refreshPing]);
  useEffect(() => {
    drainFullRef.current = () => {
      const reason = pendingFullReasonRef.current;
      if (reason && mountedRef.current) scheduleAutoPing(reason, 0);
    };
  }, [scheduleAutoPing]);

  // Only a successful catalog commit or an explicit click starts a batch.
  // Resume one deferred request when the old native IPC calls actually settle.
  useEffect(() => onPingCapacity(() => {
    if (autoTimerRef.current === null && !inFlightRef.current) drainFullRef.current();
  }), []);

  // Catalog replacements invalidate application by snapshot identity, but let
  // the bounded old batch drain before a coalesced full refresh starts.
  const operationActive = Boolean(runtimeStatus.operation);
  useLayoutEffect(() => {
    if (operationActive || connectionState === 'connecting' || connectionState === 'disconnecting') {
      // Keep started IPC calls and their results. Resume the same queue at
      // its first unstarted target, without measuring completed rows twice.
      if (inFlightRef.current && !pauseRef.current) {
        let resume!: () => void;
        const wait = new Promise<void>(resolve => { resume = resolve; });
        pauseRef.current = { wait, resume };
      }
    } else {
      pauseRef.current?.resume();
      pauseRef.current = null;
    }
  }, [connectionState, operationActive]);
  useEffect(() => {
    if (!operationActive && connectionState !== 'connecting' && connectionState !== 'disconnecting'
        && !inFlightRef.current && autoTimerRef.current === null) drainFullRef.current();
  }, [connectionState, operationActive]);
  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; cancelPing(); };
  }, [cancelPing]);

  return {
    isCheckingPing,
    pingProgress,
    checkingPingServerIds,
    refreshPing,
    scheduleAutoPing,
    cancelPing
  };
}

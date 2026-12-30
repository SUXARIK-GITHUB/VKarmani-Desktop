import type { ConnectivityProbe, VpnServer } from '../types/vpn';
import { getServerPingTargets } from './serverPing';
import { serverMeasurementIdentity } from './serverMeasurements';

// Four matches the existing helper budget and the native ping admission limit.
// A connected VPN no longer forces a serial worker: ping never mutates routing.
export const PING_CONCURRENCY = 4;
export const PING_ITEM_TIMEOUT_MS = 9000;
export const PING_BATCH_TIMEOUT_MS = 60000;
export type PingResult = { id: string; status: 'ok' | 'timeout' | 'unreachable' | 'not-measured' | 'cancelled'; probe?: ConnectivityProbe };
export interface PingBatchResult { results: PingResult[]; durationMs: number; success: number; timeout: number; unreachable: number; notMeasured: number; cancelled: number }

// This budget belongs to the WebView, not to a batch. A new click, navigation
// or session cannot replace an IPC call whose result has not settled yet.
let outstandingProbes = 0;
const capacityObservers = new Set<() => void>();

export function onPingCapacity(callback: () => void) {
  capacityObservers.add(callback);
  return () => { capacityObservers.delete(callback); };
}

export function hasPingCapacity() {
  return outstandingProbes < PING_CONCURRENCY;
}

export async function runPingBatch(targets: VpnServer[], probe: (server: VpnServer, signal: AbortSignal) => Promise<ConnectivityProbe>, signal: AbortSignal, progress: (completed: number) => void = () => {}, pause?: () => Promise<void> | undefined, expired = () => false): Promise<PingBatchResult> {
  const started = performance.now();
  // Flatten into the same shared queue: no per-Auto pool and no nested budget.
  const groups = targets.map(getServerPingTargets);
  const jobs = groups.flatMap((members, logical) => members.map(target => ({ target, logical })));
  const outcomes: PingResult[][] = groups.map(() => []);
  let cursor = 0, completed = groups.filter(group => !group.length).length;
  if (completed) progress(completed);
  const worker = async () => {
    while (!signal.aborted && !expired() && performance.now() - started < PING_BATCH_TIMEOUT_MS) {
      const wait = pause?.();
      if (wait) {
        await wait;
        continue;
      }
      if (!hasPingCapacity()) return;
      const index = cursor++;
      if (index >= jobs.length) return;
      const { target, logical } = jobs[index];
      const remaining = PING_BATCH_TIMEOUT_MS - (performance.now() - started);
      if (remaining <= 0) return;
      outstandingProbes++;
      const operation = Promise.resolve()
        .then(() => signal.aborted ? undefined : probe(target, signal))
        .finally(() => {
          if (--outstandingProbes === PING_CONCURRENCY - 1) capacityObservers.forEach(notify => notify());
        });
      let exceededDeadline = false;
      const outcome = await new Promise<PingResult>(resolve => {
        let settled = false;
        const finish = (result: PingResult) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(signal.aborted ? { id: target.id, status: 'cancelled' } : result);
        };
        const timer = setTimeout(() => { exceededDeadline = true; finish({ id: target.id, status: 'not-measured' }); }, Math.min(PING_ITEM_TIMEOUT_MS, remaining));
        // The client deadline cannot cancel an outstanding IPC call.
        void operation.then(value => {
          const valid = value?.success === true && typeof value.latencyMs === 'number' && Number.isFinite(value.latencyMs) && value.latencyMs > 0;
          const failed = value?.success === false && typeof value.message === 'string'
            && /reason=DIRECT_CONNECT(?:_TIMEOUT|(?:_ERROR)?:(?:10054|10060|10061))(?:;|$)/.test(value.message);
          const status = valid ? 'ok' : !failed ? 'not-measured'
            : value.message?.includes('reason=DIRECT_CONNECT_TIMEOUT') ? 'timeout' : 'unreachable';
          finish({ id: target.id, status, probe: value });
        }, error => {
          // A closed channel, helper error or client deadline is not a negative TCP reply.
          const code = error instanceof Error ? error.message : String(error);
          finish({ id: target.id, status: /^DNS_TIMEOUT(?:\b|:)/.test(code) ? 'timeout' : 'not-measured' });
        });
      });
      outcomes[logical].push(outcome);
      if (outcomes[logical].length === groups[logical].length) progress(++completed);
      if (exceededDeadline) return;
    }
  };
  await Promise.all(Array.from({ length: Math.min(PING_CONCURRENCY, jobs.length) }, worker));
  const results: PingResult[] = targets.map((target, logical) => {
    if (signal.aborted) return { id: target.id, status: 'cancelled' };
    const values = outcomes[logical];
    // Preserve ordinary-node failure diagnostics exactly; only Auto aggregates.
    if (target.runtimeTemplate?.profileKind !== 'auto' && values[0]) return values[0];
    const best = values.filter(result => result.status === 'ok').reduce<PingResult | undefined>((current, result) =>
      !current || result.probe!.latencyMs! < current.probe!.latencyMs! ? result : current, undefined);
    if (best) return { ...best, id: target.id };
    const incomplete = !groups[logical].length || values.length < groups[logical].length || values.some(result => result.status === 'not-measured');
    return { id: target.id, status: incomplete ? 'not-measured' : values.some(result => result.status === 'timeout') ? 'timeout' : 'unreachable' };
  });
  return { results, durationMs: performance.now() - started, success: results.filter(r => r.status === 'ok').length, timeout: results.filter(r => r.status === 'timeout').length, unreachable: results.filter(r => r.status === 'unreachable').length, notMeasured: results.filter(r => r.status === 'not-measured').length, cancelled: results.filter(r => r.status === 'cancelled').length };
}
export function applyPingBatch(current: VpnServer[], snapshot: VpnServer[], batch: PingBatchResult): VpnServer[] {
  // Pointer identity covers replacement even when IDs/endpoint labels are equal.
  if (current !== snapshot) return current;
  const results = new Map(batch.results.filter(result => result.status !== 'cancelled' && result.status !== 'not-measured').map(result => [result.id, result]));
  if (!results.size) return current;
  const checkedAt = new Date().toISOString();
  return current.map(server => {
    const result = results.get(server.id);
    if (!result) return server;
    return { ...server, latency: result.status === 'ok' ? result.probe!.latencyMs! : null, latencyStatus: result.status === 'ok' ? 'ok' as const : 'failed' as const, latencyCheckedAt: checkedAt,
      latencyIdentity: serverMeasurementIdentity(server), latencySource: server.runtimeTemplate?.profileKind === 'auto' ? 'auto-members-physical-tcp' as const : 'physical-tcp' as const };
  });
}

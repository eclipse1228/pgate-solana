import type {
  CircuitBreakerConfig,
  CircuitBreakerState,
  ThreatFinding,
  VelocityLimitConfig,
  VelocitySnapshot,
  Verdict,
} from './schema.js';

/**
 * Stateful Pre-Execution Runtime Guard (Zero external deps):
 * - Fordefi / Fireblocks TAP-style Rolling-Window Velocity Budget (stops salami-slicing / smurfing drains)
 * - Hypernative Guardian-style Automatic Circuit Breaker & Emergency Pause (-32003 lockdown on repeat attacks)
 * - Dry-run invariant: `simulateTransaction` / `/proofgate/inspect` pass `commit: false` so read-only checks
 *   never consume velocity budget or trip the breaker; ONLY real `sendTransaction` commits state.
 */

export interface SpendRecord {
  ts: number;
  signerKey: string;
  usdOutflow: number;
  solOutflow: number;
}

export interface RuntimeGuardPersistedEvent {
  type: 'allow_spend' | 'reject' | 'pause' | 'reset';
  ts: number;
  signerKey?: string;
  usdOutflow?: number;
  solOutflow?: number;
  reason?: string;
}

export interface RuntimeGuardStatus {
  circuitBreaker: {
    state: CircuitBreakerState;
    manualPause: boolean;
    consecutiveRejects: number;
    maxConsecutiveRejects: number;
    windowRejects: number;
    maxWindowRejects: number;
    rejectWindowSec: number;
    trippedAtIso?: string;
    openUntilIso?: string;
    reason?: string;
  };
  velocity: VelocitySnapshot;
  bySigner: Record<string, VelocitySnapshot>;
}

const DEFAULT_VELOCITY: VelocityLimitConfig = {
  windowSec: 3600,
  maxUsdOutflow: 1_000,
  maxSolOutflow: 15,
  maxTxCount: 20,
  scope: 'per-signer',
};

const DEFAULT_CIRCUIT_BREAKER: CircuitBreakerConfig = {
  maxConsecutiveRejects: 3,
  maxWindowRejects: 5,
  rejectWindowSec: 600,
  cooldownMs: 300_000,
};

export class RuntimeFirewallGuard {
  private velocityCfg: VelocityLimitConfig;
  private cbCfg: CircuitBreakerConfig;
  private spends: SpendRecord[] = [];
  private rejectTimestamps: number[] = [];
  private consecutiveRejects = 0;
  private state: CircuitBreakerState = 'CLOSED';
  private manualPause = false;
  private trippedAtMs?: number;
  private openUntilMs?: number;
  private trippedReason?: string;

  constructor(opts?: {
    velocity?: Partial<VelocityLimitConfig>;
    circuitBreaker?: Partial<CircuitBreakerConfig>;
  }) {
    this.velocityCfg = { ...DEFAULT_VELOCITY, ...(opts?.velocity ?? {}) };
    this.cbCfg = { ...DEFAULT_CIRCUIT_BREAKER, ...(opts?.circuitBreaker ?? {}) };
  }

  public updateConfig(opts: {
    velocity?: Partial<VelocityLimitConfig>;
    circuitBreaker?: Partial<CircuitBreakerConfig>;
  }): void {
    if (opts.velocity) this.velocityCfg = { ...this.velocityCfg, ...opts.velocity };
    if (opts.circuitBreaker) this.cbCfg = { ...this.cbCfg, ...opts.circuitBreaker };
  }

  private prune(nowMs: number): void {
    const velCutoff = nowMs - this.velocityCfg.windowSec * 1000;
    if (this.spends.length > 0) {
      this.spends = this.spends.filter((s) => s.ts >= velCutoff);
    }
    const rejCutoff = nowMs - this.cbCfg.rejectWindowSec * 1000;
    if (this.rejectTimestamps.length > 0) {
      this.rejectTimestamps = this.rejectTimestamps.filter((t) => t >= rejCutoff);
    }
    // Auto-recover from automatic cooldown if NOT manually paused
    if (
      this.state === 'OPEN' &&
      !this.manualPause &&
      this.openUntilMs !== undefined &&
      nowMs >= this.openUntilMs
    ) {
      this.state = 'CLOSED';
      this.consecutiveRejects = 0;
      this.trippedAtMs = undefined;
      this.openUntilMs = undefined;
      this.trippedReason = undefined;
    }
  }

  private bucketKey(signerKey: string): string {
    return this.velocityCfg.scope === 'global' ? '__global__' : signerKey || 'unknown-signer';
  }

  public getVelocitySnapshot(signerKey = '__global__', nowMs = Date.now()): VelocitySnapshot {
    this.prune(nowMs);
    const key = this.bucketKey(signerKey);
    const matching =
      this.velocityCfg.scope === 'global'
        ? this.spends
        : this.spends.filter((s) => s.signerKey === key);
    let usdUsed = 0;
    let solUsed = 0;
    for (const s of matching) {
      usdUsed += s.usdOutflow;
      solUsed += s.solOutflow;
    }
    usdUsed = Number(usdUsed.toFixed(2));
    solUsed = Number(solUsed.toFixed(4));
    return {
      scope: this.velocityCfg.scope,
      windowSec: this.velocityCfg.windowSec,
      windowUsdUsed: usdUsed,
      windowUsdLimit: this.velocityCfg.maxUsdOutflow,
      windowUsdRemaining: Number(Math.max(0, this.velocityCfg.maxUsdOutflow - usdUsed).toFixed(2)),
      windowSolUsed: solUsed,
      windowSolLimit: this.velocityCfg.maxSolOutflow,
      windowTxCount: matching.length,
      windowTxLimit: this.velocityCfg.maxTxCount,
    };
  }

  public getStatus(signerKey = '__global__', nowMs = Date.now()): RuntimeGuardStatus {
    this.prune(nowMs);
    const signers = new Set<string>(this.spends.map((s) => s.signerKey));
    const bySigner: Record<string, VelocitySnapshot> = {};
    for (const sk of signers) {
      bySigner[sk] = this.getVelocitySnapshot(sk, nowMs);
    }
    return {
      circuitBreaker: {
        state: this.state,
        manualPause: this.manualPause,
        consecutiveRejects: this.consecutiveRejects,
        maxConsecutiveRejects: this.cbCfg.maxConsecutiveRejects,
        windowRejects: this.rejectTimestamps.length,
        maxWindowRejects: this.cbCfg.maxWindowRejects,
        rejectWindowSec: this.cbCfg.rejectWindowSec,
        trippedAtIso: this.trippedAtMs ? new Date(this.trippedAtMs).toISOString() : undefined,
        openUntilIso: this.openUntilMs ? new Date(this.openUntilMs).toISOString() : undefined,
        reason: this.trippedReason,
      },
      velocity: this.getVelocitySnapshot(signerKey, nowMs),
      bySigner,
    };
  }

  /**
   * Step 1: Pre-Execution Circuit Breaker Gate (runs BEFORE simulation/broadcast).
   */
  public checkCircuitBreaker(nowMs = Date.now()): {
    open: boolean;
    finding?: ThreatFinding;
    reason?: string;
  } {
    this.prune(nowMs);
    if (this.state !== 'OPEN') return { open: false };
    const reason =
      this.trippedReason ??
      `Circuit breaker OPEN (${this.consecutiveRejects} consecutive rejects; emergency lockdown active).`;
    return {
      open: true,
      reason,
      finding: {
        id: 'sol-circuit-breaker-open',
        ruleCode: 'SOL_CIRCUIT_BREAKER_TRIPPED',
        severity: 'CRITICAL',
        title: 'Emergency Circuit Breaker OPEN — Outbound Execution Locked (-32003)',
        summary: reason,
        technicalDetail: `State=OPEN, manualPause=${this.manualPause}, consecutiveRejects=${this.consecutiveRejects}/${this.cbCfg.maxConsecutiveRejects}, windowRejects=${this.rejectTimestamps.length}/${this.cbCfg.maxWindowRejects}. Operator must reset or wait for cooldown.`,
        mitigation: 'Investigate prior REJECT receipts in the RFC 6962 ledger before calling /proofgate/circuit-breaker/reset.',
      },
    };
  }

  /**
   * Step 2: Evaluate Rolling-Window Velocity Budget (non-mutating dry-run safe).
   */
  public checkVelocity(input: {
    signerKey: string;
    usdOutflow: number;
    solOutflow: number;
    nowMs?: number;
  }): { exceeded: boolean; findings: ThreatFinding[]; projected: VelocitySnapshot } {
    const nowMs = input.nowMs ?? Date.now();
    const snap = this.getVelocitySnapshot(input.signerKey, nowMs);
    const usdAdd = Number.isFinite(input.usdOutflow) && input.usdOutflow > 0 ? input.usdOutflow : 0;
    const solAdd = Number.isFinite(input.solOutflow) && input.solOutflow > 0 ? input.solOutflow : 0;

    const nextUsd = Number((snap.windowUsdUsed + usdAdd).toFixed(2));
    const nextSol = Number((snap.windowSolUsed + solAdd).toFixed(4));
    const nextTx = snap.windowTxCount + 1;

    const findings: ThreatFinding[] = [];
    if (usdAdd > 0 && nextUsd > snap.windowUsdLimit) {
      findings.push({
        id: 'sol-velocity-usd-cap',
        ruleCode: 'SOL_VELOCITY_USD_CAP_EXCEEDED',
        severity: 'CRITICAL',
        title: `Rolling Velocity USD Cap Exceeded ($${nextUsd.toLocaleString()} > $${snap.windowUsdLimit.toLocaleString()} / ${snap.windowSec}s)`,
        summary: `Cumulative USD outflow over the last ${snap.windowSec}s would reach $${nextUsd.toLocaleString()} (prior $${snap.windowUsdUsed.toLocaleString()} + this tx $${usdAdd.toFixed(2)}), breaching the rolling budget ($${snap.windowUsdLimit.toLocaleString()}). Blocks salami-slicing / split-transfer drains.`,
        technicalDetail: `scope=${snap.scope}, signer=${input.signerKey}, windowSec=${snap.windowSec}, usedUsd=${snap.windowUsdUsed}, addUsd=${usdAdd}, limitUsd=${snap.windowUsdLimit}.`,
        mitigation: 'Wait for the rolling window to decay or authorize a higher policy budget via Admin-signed policy.',
      });
    }
    if (solAdd > 0 && nextSol > snap.windowSolLimit) {
      findings.push({
        id: 'sol-velocity-sol-cap',
        ruleCode: 'SOL_VELOCITY_SOL_CAP_EXCEEDED',
        severity: 'CRITICAL',
        title: `Rolling Velocity SOL Cap Exceeded (${nextSol.toFixed(4)} > ${snap.windowSolLimit} SOL / ${snap.windowSec}s)`,
        summary: `Cumulative SOL outflow over the last ${snap.windowSec}s would reach ${nextSol.toFixed(4)} SOL, exceeding the ${snap.windowSolLimit} SOL rolling cap.`,
        technicalDetail: `scope=${snap.scope}, signer=${input.signerKey}, usedSol=${snap.windowSolUsed}, addSol=${solAdd}, limitSol=${snap.windowSolLimit}.`,
        mitigation: 'Throttle autonomous transfers or adjust signed PolicyProfile velocityLimits.',
      });
    }
    if (nextTx > snap.windowTxLimit) {
      findings.push({
        id: 'sol-velocity-tx-rate',
        ruleCode: 'SOL_VELOCITY_TX_RATE_EXCEEDED',
        severity: 'CRITICAL',
        title: `Rolling Velocity TX Rate Limit Exceeded (${nextTx} > ${snap.windowTxLimit} txs / ${snap.windowSec}s)`,
        summary: `Transaction count over the last ${snap.windowSec}s would reach ${nextTx}, breaching the max ${snap.windowTxLimit} tx rolling rate cap.`,
        technicalDetail: `scope=${snap.scope}, signer=${input.signerKey}, usedTx=${snap.windowTxCount}, limitTx=${snap.windowTxLimit}.`,
        mitigation: 'Pause runaway agent loop before resuming outbound broadcasts.',
      });
    }

    return {
      exceeded: findings.length > 0,
      findings,
      projected: {
        ...snap,
        windowUsdUsed: nextUsd,
        windowUsdRemaining: Number(Math.max(0, snap.windowUsdLimit - nextUsd).toFixed(2)),
        windowSolUsed: nextSol,
        windowTxCount: nextTx,
      },
    };
  }

  /**
   * Step 3: Commit execution outcome (ONLY when `commit === true`, i.e., real `sendTransaction`).
   */
  public commitOutcome(input: {
    signerKey: string;
    usdOutflow: number;
    solOutflow: number;
    verdict: Verdict;
    nowMs?: number;
  }): {
    trippedNow: boolean;
    event?: RuntimeGuardPersistedEvent;
    snapshot: VelocitySnapshot;
  } {
    const nowMs = input.nowMs ?? Date.now();
    this.prune(nowMs);
    const key = this.bucketKey(input.signerKey);

    if (input.verdict === 'ALLOW') {
      const usd = Number.isFinite(input.usdOutflow) && input.usdOutflow > 0 ? input.usdOutflow : 0;
      const sol = Number.isFinite(input.solOutflow) && input.solOutflow > 0 ? input.solOutflow : 0;
      this.spends.push({ ts: nowMs, signerKey: key, usdOutflow: usd, solOutflow: sol });
      this.consecutiveRejects = 0;
      return {
        trippedNow: false,
        event: { type: 'allow_spend', ts: nowMs, signerKey: key, usdOutflow: usd, solOutflow: sol },
        snapshot: this.getVelocitySnapshot(input.signerKey, nowMs),
      };
    }

    if (input.verdict === 'REJECT') {
      this.consecutiveRejects += 1;
      this.rejectTimestamps.push(nowMs);
      let trippedNow = false;
      if (this.state === 'CLOSED') {
        if (this.consecutiveRejects >= this.cbCfg.maxConsecutiveRejects) {
          this.state = 'OPEN';
          this.trippedAtMs = nowMs;
          this.openUntilMs = nowMs + this.cbCfg.cooldownMs;
          this.trippedReason = `Auto-tripped after ${this.consecutiveRejects} consecutive REJECT verdicts (cooldown ${Math.round(this.cbCfg.cooldownMs / 1000)}s).`;
          trippedNow = true;
        } else if (this.rejectTimestamps.length >= this.cbCfg.maxWindowRejects) {
          this.state = 'OPEN';
          this.trippedAtMs = nowMs;
          this.openUntilMs = nowMs + this.cbCfg.cooldownMs;
          this.trippedReason = `Auto-tripped after ${this.rejectTimestamps.length} REJECT verdicts within ${this.cbCfg.rejectWindowSec}s.`;
          trippedNow = true;
        }
      }
      return {
        trippedNow,
        event: { type: 'reject', ts: nowMs, signerKey: key },
        snapshot: this.getVelocitySnapshot(input.signerKey, nowMs),
      };
    }

    // HOLD does not consume spend budget nor trip consecutive REJECT breaker
    return {
      trippedNow: false,
      snapshot: this.getVelocitySnapshot(input.signerKey, nowMs),
    };
  }

  public pause(reason = 'Manual operator emergency pause', nowMs = Date.now()): RuntimeGuardPersistedEvent {
    this.state = 'OPEN';
    this.manualPause = true;
    this.trippedAtMs = nowMs;
    this.openUntilMs = undefined;
    this.trippedReason = reason;
    return { type: 'pause', ts: nowMs, reason };
  }

  public reset(nowMs = Date.now(), clearVelocity = false): RuntimeGuardPersistedEvent {
    this.state = 'CLOSED';
    this.manualPause = false;
    this.consecutiveRejects = 0;
    this.rejectTimestamps = [];
    this.trippedAtMs = undefined;
    this.openUntilMs = undefined;
    this.trippedReason = undefined;
    if (clearVelocity) {
      this.spends = [];
    }
    return { type: 'reset', ts: nowMs };
  }

  public hydrateFromJsonl(jsonlText: string, nowMs = Date.now()): number {
    let applied = 0;
    for (const rawLine of jsonlText.split('\n')) {
      const line = rawLine.trim();
      if (!line) continue;
      try {
        const ev = JSON.parse(line) as RuntimeGuardPersistedEvent;
        if (!ev || typeof ev.ts !== 'number') continue;
        if (ev.type === 'allow_spend') {
          this.spends.push({
            ts: ev.ts,
            signerKey: ev.signerKey ?? '__global__',
            usdOutflow: ev.usdOutflow ?? 0,
            solOutflow: ev.solOutflow ?? 0,
          });
          this.consecutiveRejects = 0;
          applied++;
        } else if (ev.type === 'reject') {
          this.consecutiveRejects += 1;
          this.rejectTimestamps.push(ev.ts);
          applied++;
        } else if (ev.type === 'pause') {
          this.pause(ev.reason, ev.ts);
          applied++;
        } else if (ev.type === 'reset') {
          this.reset(ev.ts, false);
          applied++;
        }
      } catch {
        // Skip malformed lines without crashing hydration
      }
    }
    this.prune(nowMs);
    return applied;
  }
}

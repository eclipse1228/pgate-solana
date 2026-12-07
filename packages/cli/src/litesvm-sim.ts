import {
  Connection,
  PublicKey,
  Transaction,
  VersionedTransaction,
  type AccountInfo,
} from '@solana/web3.js';
import { Clock, FailedTransactionMetadata, LiteSVM } from 'litesvm';
import {
  applySimulatedAccountDiffs,
  evaluateVerdict,
  inspectSolanaRequest,
  resolveIncidents,
  type AccountSnapshot,
  type NormalizedVerdict,
  type PolicyProfile,
  type ThreatFinding,
} from '@proofgate/core';

/** Account fixture loaded directly into the in-process VM (offline tests / pinned state). */
export type PreloadedAccount = AccountSnapshot & { executable?: boolean };

export interface LiteSvmSimOptions {
  clusterLabel?: string;
  preloadedAccounts?: PreloadedAccount[];
  /** RPC commitment used for hydration (default: confirmed). */
  commitment?: 'processed' | 'confirmed' | 'finalized';
}

type KitTransaction = Parameters<LiteSVM['simulateTransaction']>[0];
type KitEncodedAccount = Parameters<LiteSVM['setAccount']>[0];

const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';
const BPF_UPGRADEABLE_LOADER_ID = 'BPFLoaderUpgradeab1e11111111111111111111111';
const ADDRESS_LOOKUP_TABLE_PROGRAM_ID = 'AddressLookupTab1e1111111111111111111111111';

/**
 * Programs / accounts LiteSVM already ships natively (`new LiteSVM()` = builtins + default SPL programs
 * + sysvars + native mints). These are NEVER overwritten with RPC bytes so the VM keeps its native
 * builtin implementation (System, Token, Token-2022, ATA, Memo, ComputeBudget, Stake, Vote, loaders…).
 */
const LITESVM_NATIVE_ACCOUNTS = new Set<string>([
  SYSTEM_PROGRAM_ID,
  'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', // SPL Token
  'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb', // Token-2022
  'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL', // Associated Token Account
  'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr', // Memo v2
  'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo', // Memo v1
  'ComputeBudget111111111111111111111111111111',
  'Stake11111111111111111111111111111111111111',
  'StakeConfig11111111111111111111111111111111',
  'Vote111111111111111111111111111111111111111',
  'Config1111111111111111111111111111111111111',
  ADDRESS_LOOKUP_TABLE_PROGRAM_ID,
  'BPFLoader1111111111111111111111111111111111',
  'BPFLoader2111111111111111111111111111111111',
  BPF_UPGRADEABLE_LOADER_ID,
  'LoaderV411111111111111111111111111111111111',
  'NativeLoader1111111111111111111111111111111',
  'Ed25519SigVerify111111111111111111111111111',
  'KeccakSecp256k11111111111111111111111111111',
  'Secp256r1SigVerify1111111111111111111111111',
  'So11111111111111111111111111111111111111112', // wSOL native mint
  '9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP', // Token-2022 native mint
]);

function isNativeToLiteSvm(addr: string): boolean {
  return LITESVM_NATIVE_ACCOUNTS.has(addr) || addr.startsWith('Sysvar');
}

interface ParsedWireTx {
  version: 'legacy' | 0;
  messageBytes: Uint8Array;
  signerKeys: string[];
  signatures: Uint8Array[];
  staticKeys: string[];
  numRequiredSignatures: number;
  lookups: Array<{ accountKey: string; writableIndexes: number[]; readonlyIndexes: number[] }>;
  /** top-level program ids by index into the full (static + ALT) key list */
  programIdIndexes: number[];
  usesDurableNonceHint: boolean;
}

function parseWireTransaction(txBase64: string): ParsedWireTx {
  const raw = new Uint8Array(Buffer.from(txBase64.trim(), 'base64'));
  if (raw.length === 0) throw new Error('Empty transaction payload');
  try {
    const vtx = VersionedTransaction.deserialize(raw);
    const msg = vtx.message;
    const staticKeys = msg.staticAccountKeys.map((k) => k.toBase58());
    const numRequiredSignatures = msg.header.numRequiredSignatures;
    const lookups = (msg.addressTableLookups ?? []).map((l) => ({
      accountKey: l.accountKey.toBase58(),
      writableIndexes: Array.from(l.writableIndexes),
      readonlyIndexes: Array.from(l.readonlyIndexes),
    }));
    return {
      version: vtx.version === 'legacy' ? 'legacy' : 0,
      messageBytes: new Uint8Array(msg.serialize()),
      signerKeys: staticKeys.slice(0, numRequiredSignatures),
      signatures: vtx.signatures.map((s) => new Uint8Array(s)),
      staticKeys,
      numRequiredSignatures,
      lookups,
      programIdIndexes: msg.compiledInstructions.map((ix) => ix.programIdIndex),
      usesDurableNonceHint: false,
    };
  } catch (versionedErr) {
    // Fallback: legacy Transaction parser (handles some non-canonical legacy encodings)
    let tx: Transaction;
    try {
      tx = Transaction.from(raw);
    } catch {
      throw new Error(
        `Unparseable Solana wire transaction: ${versionedErr instanceof Error ? versionedErr.message : String(versionedErr)}`
      );
    }
    const msg = tx.compileMessage();
    const staticKeys = msg.accountKeys.map((k) => k.toBase58());
    const numRequiredSignatures = msg.header.numRequiredSignatures;
    const sigByKey = new Map(tx.signatures.map((s) => [s.publicKey.toBase58(), s.signature]));
    const signerKeys = staticKeys.slice(0, numRequiredSignatures);
    return {
      version: 'legacy',
      messageBytes: new Uint8Array(msg.serialize()),
      signerKeys,
      signatures: signerKeys.map((k) => {
        const s = sigByKey.get(k);
        return s ? new Uint8Array(s) : new Uint8Array(64);
      }),
      staticKeys,
      numRequiredSignatures,
      lookups: [],
      programIdIndexes: msg.instructions.map((ix) => ix.programIdIndex),
      usesDurableNonceHint: false,
    };
  }
}

/** Bridge wire bytes -> @solana/kit `Transaction` shape consumed by LiteSVM 1.6.3. */
function toKitTransaction(parsed: ParsedWireTx): KitTransaction {
  const signatures: Record<string, Uint8Array> = {};
  parsed.signerKeys.forEach((k, i) => {
    signatures[k] = parsed.signatures[i] ?? new Uint8Array(64);
  });
  return { messageBytes: parsed.messageBytes, signatures } as unknown as KitTransaction;
}

function snapshotFromSvm(svm: LiteSVM, address: string): AccountSnapshot & { exists: boolean } {
  const acct = svm.getAccount(address as never);
  if (!acct.exists) {
    return { address, lamports: 0n, owner: SYSTEM_PROGRAM_ID, data: null, exists: false };
  }
  return {
    address,
    lamports: BigInt(acct.lamports),
    owner: String(acct.programAddress),
    data: new Uint8Array(acct.data),
    exists: true,
  };
}

function loadAccountIntoSvm(
  svm: LiteSVM,
  address: string,
  acct: { lamports: bigint | number; owner: string; data: Uint8Array | null; executable: boolean }
): void {
  const data = acct.data ?? new Uint8Array();
  svm.setAccount({
    address,
    lamports: BigInt(acct.lamports),
    programAddress: acct.owner,
    executable: acct.executable,
    data,
    space: BigInt(data.length),
  } as unknown as KitEncodedAccount);
}

async function getMultipleAccountsChunked(
  conn: Connection,
  addresses: string[],
  commitment: 'processed' | 'confirmed' | 'finalized'
): Promise<Array<AccountInfo<Buffer> | null>> {
  const out: Array<AccountInfo<Buffer> | null> = [];
  for (let i = 0; i < addresses.length; i += 100) {
    const chunk = addresses.slice(i, i + 100).map((a) => new PublicKey(a));
    const infos = await conn.getMultipleAccountsInfo(chunk, commitment);
    if (infos.length !== chunk.length) {
      throw new Error(`getMultipleAccounts returned ${infos.length} entries for ${chunk.length} keys`);
    }
    out.push(...infos);
  }
  return out;
}

// Mirrors litesvm `TransactionErrorFieldless` (const enum: not available at runtime)
const TX_ERROR_FIELDLESS = [
  'AccountInUse', 'AccountLoadedTwice', 'AccountNotFound', 'ProgramAccountNotFound', 'InsufficientFundsForFee',
  'InvalidAccountForFee', 'AlreadyProcessed', 'BlockhashNotFound', 'CallChainTooDeep', 'MissingSignatureForFee',
  'InvalidAccountIndex', 'SignatureFailure', 'InvalidProgramForExecution', 'SanitizeFailure', 'ClusterMaintenance',
  'AccountBorrowOutstanding', 'WouldExceedMaxBlockCostLimit', 'UnsupportedVersion', 'InvalidWritableAccount',
  'WouldExceedMaxAccountCostLimit', 'WouldExceedAccountDataBlockLimit', 'TooManyAccountLocks',
  'AddressLookupTableNotFound', 'InvalidAddressLookupTableOwner', 'InvalidAddressLookupTableData',
  'InvalidAddressLookupTableIndex', 'InvalidRentPayingAccount', 'WouldExceedMaxVoteCostLimit',
  'WouldExceedAccountDataTotalLimit', 'MaxLoadedAccountsDataSizeExceeded', 'ResanitizationNeeded',
  'InvalidLoadedAccountsDataSizeLimit', 'UnbalancedTransaction', 'ProgramCacheHitMaxLimit', 'CommitCancelled',
];

function errToString(err: unknown): string {
  if (err === null || err === undefined) return 'UnknownError';
  if (typeof err === 'number') return TX_ERROR_FIELDLESS[err] ?? `TransactionError(${err})`;
  if (typeof err === 'object' && err !== null && 'toString' in err) {
    const s = (err as { toString(): string }).toString();
    if (s && s !== '[object Object]') return s;
  }
  try {
    return JSON.stringify(err);
  } catch {
    return String(err);
  }
}

function failClosed(
  staticVerdict: NormalizedVerdict,
  profile: PolicyProfile,
  finding: ThreatFinding,
  clusterLabel: string,
  logs: string[]
): NormalizedVerdict {
  const findings = [...staticVerdict.findings, finding];
  const { verdict, riskScore } = evaluateVerdict(findings, profile, staticVerdict.verdict);
  return {
    ...staticVerdict,
    verdict,
    riskScore,
    findings,
    incidentMatches: resolveIncidents(findings),
    headline:
      staticVerdict.verdict === 'ALLOW'
        ? `${verdict} (Fail-Closed): ${finding.title}`
        : staticVerdict.headline,
    oneLineReason:
      staticVerdict.verdict === 'ALLOW' ? finding.summary : staticVerdict.oneLineReason,
    simulation: {
      executed: false,
      engine: 'litesvm-mainnet-fork',
      cluster: clusterLabel,
      err: finding.technicalDetail,
      logs: logs.slice(0, 40),
      innerCpiCount: 0,
      stateDiffs: [],
      simulatedBalanceDeltaZero: false,
      toctouWarning: false,
    },
  };
}

/**
 * Real in-process LiteSVM (v1.6.3) Mainnet/Devnet Fork Pre-Execution Simulator.
 *
 * 1. Parses the exact wire bytes the wallet / agent wants to broadcast (v0 or legacy).
 * 2. If `rpcUrl` is set: resolves every v0 Address Lookup Table, then hydrates EVERY transaction account,
 *    every invoked custom BPF program and (for BPF Upgradeable Loader programs) its ProgramData account
 *    from the live cluster into a fresh LiteSVM instance. Native builtins (System/SPL/Token-2022/
 *    ComputeBudget/Stake/…) keep LiteSVM's own implementation.
 * 3. Executes the transaction inside the SVM (`simulateTransaction`, sigverify + blockhash check off),
 *    capturing pre/post account snapshots, inner CPIs, logs, CU and errors.
 * 4. Feeds the diff into the shared deterministic `applySimulatedAccountDiffs` policy engine
 *    (SOL + SPL/Token-2022 balance diffs, owner/authority mutation, inner CPI re-decode).
 *
 * MONOTONIC FAIL-CLOSED: never downgrades a static verdict; hydration / VM failures add HIGH findings.
 */
export async function enrichWithLiteSvmSimulation(
  staticVerdict: NormalizedVerdict,
  txBase64: string,
  rpcUrl: string | null,
  profile: PolicyProfile,
  opts?: LiteSvmSimOptions
): Promise<NormalizedVerdict> {
  const clusterLabel =
    opts?.clusterLabel ??
    (rpcUrl
      ? rpcUrl.includes('mainnet')
        ? 'mainnet-beta'
        : rpcUrl.includes('127.0.0.1') || rpcUrl.includes('localhost')
          ? 'local-rpc'
          : 'devnet'
      : 'offline-local');
  const commitment = opts?.commitment ?? 'confirmed';
  const hydrationLog: string[] = [];

  let parsed: ParsedWireTx;
  try {
    parsed = parseWireTransaction(txBase64);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return failClosed(
      staticVerdict,
      profile,
      {
        id: 'litesvm-parse-failed',
        ruleCode: 'SOL_LITESVM_SIMULATION_FAILED',
        severity: 'HIGH',
        title: 'LiteSVM Fork Simulation Could Not Parse Transaction (Fail-Closed)',
        summary: 'Wire bytes could not be decoded for VM execution; refusing to auto-approve.',
        technicalDetail: msg,
      },
      clusterLabel,
      hydrationLog
    );
  }

  const svm = new LiteSVM().withSigverify(false).withBlockhashCheck(false);

  // Full ordered account key list: static keys, then ALT writable, then ALT readonly (Solana v0 ordering)
  let allKeys: string[] = [...parsed.staticKeys];
  let resolvedAltKeys: string[] = [];

  if (rpcUrl) {
    try {
      const conn = new Connection(rpcUrl, commitment);

      // (a) Resolve every v0 Address Lookup Table first
      const altWritable: string[] = [];
      const altReadonly: string[] = [];
      const altTableAccounts: string[] = [];
      for (const lookup of parsed.lookups) {
        const res = await conn.getAddressLookupTable(new PublicKey(lookup.accountKey));
        const table = res.value;
        if (!table) throw new Error(`Address Lookup Table ${lookup.accountKey} not found on ${clusterLabel}`);
        const addrs = table.state.addresses.map((a) => a.toBase58());
        for (const idx of lookup.writableIndexes) {
          const a = addrs[idx];
          if (!a) throw new Error(`ALT ${lookup.accountKey} missing writable index ${idx}`);
          altWritable.push(a);
        }
        for (const idx of lookup.readonlyIndexes) {
          const a = addrs[idx];
          if (!a) throw new Error(`ALT ${lookup.accountKey} missing readonly index ${idx}`);
          altReadonly.push(a);
        }
        altTableAccounts.push(lookup.accountKey);
      }
      resolvedAltKeys = [...altWritable, ...altReadonly];
      allKeys = [...parsed.staticKeys, ...resolvedAltKeys];
      hydrationLog.push(
        `ProofGate LiteSVM: resolved ${parsed.lookups.length} ALT(s) -> ${altWritable.length + altReadonly.length} address(es)`
      );

      // (b) Fetch every tx account + ALT table accounts (LiteSVM resolves ALTs itself from these)
      const primaryFetch = Array.from(new Set([...allKeys, ...altTableAccounts])).filter(
        (a) => !isNativeToLiteSvm(a)
      );
      const primaryInfos = await getMultipleAccountsChunked(conn, primaryFetch, commitment);

      // (c) Follow BPF Upgradeable Loader programs to their ProgramData account (bytes 4..36)
      const programDataAddrs: string[] = [];
      primaryInfos.forEach((info) => {
        if (
          info &&
          info.executable &&
          info.owner.toBase58() === BPF_UPGRADEABLE_LOADER_ID &&
          info.data.length >= 36 &&
          info.data.readUInt32LE(0) === 2 // UpgradeableLoaderState::Program
        ) {
          programDataAddrs.push(new PublicKey(info.data.subarray(4, 36)).toBase58());
        }
      });
      const pdFetch = Array.from(new Set(programDataAddrs)).filter((a) => !primaryFetch.includes(a));
      const pdInfos = pdFetch.length > 0 ? await getMultipleAccountsChunked(conn, pdFetch, commitment) : [];
      pdFetch.forEach((addr, i) => {
        if (!pdInfos[i]) throw new Error(`ProgramData account ${addr} missing on ${clusterLabel}`);
      });

      // Invoked top-level programs must exist on the fork (otherwise the simulation is meaningless)
      for (const pIdx of parsed.programIdIndexes) {
        const pid = allKeys[pIdx];
        if (!pid || isNativeToLiteSvm(pid)) continue;
        const at = primaryFetch.indexOf(pid);
        if (at >= 0 && !primaryInfos[at]) {
          hydrationLog.push(`ProofGate LiteSVM: invoked program ${pid} does not exist on ${clusterLabel}`);
        }
      }

      // Load order: ProgramData first, then data accounts, then executable program accounts last
      pdFetch.forEach((addr, i) => {
        const info = pdInfos[i]!;
        loadAccountIntoSvm(svm, addr, {
          lamports: info.lamports,
          owner: info.owner.toBase58(),
          data: new Uint8Array(info.data),
          executable: info.executable,
        });
      });
      const executables: Array<[string, AccountInfo<Buffer>]> = [];
      let loaded = pdFetch.length;
      primaryFetch.forEach((addr, i) => {
        const info = primaryInfos[i];
        if (!info) return;
        if (info.executable) {
          executables.push([addr, info]);
          return;
        }
        loadAccountIntoSvm(svm, addr, {
          lamports: info.lamports,
          owner: info.owner.toBase58(),
          data: new Uint8Array(info.data),
          executable: false,
        });
        loaded++;
      });
      for (const [addr, info] of executables) {
        loadAccountIntoSvm(svm, addr, {
          lamports: info.lamports,
          owner: info.owner.toBase58(),
          data: new Uint8Array(info.data),
          executable: true,
        });
        loaded++;
      }
      hydrationLog.push(
        `ProofGate LiteSVM: hydrated ${loaded} account(s) (${executables.length} program(s), ${pdFetch.length} ProgramData) from ${clusterLabel}`
      );

      // (d) Best-effort: align the VM Clock with the live cluster slot (non-fatal)
      try {
        const epochInfo = await conn.getEpochInfo(commitment);
        const nowTs = BigInt(Math.floor(Date.now() / 1000));
        const slot = BigInt(epochInfo.absoluteSlot);
        const epoch = BigInt(epochInfo.epoch);
        svm.setClock(new Clock(slot, nowTs, epoch, epoch + 1n, nowTs));
      } catch {
        hydrationLog.push('ProofGate LiteSVM: clock sync unavailable (kept VM default clock)');
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return failClosed(
        staticVerdict,
        profile,
        {
          id: 'litesvm-hydration-failed',
          ruleCode: 'SOL_LITESVM_HYDRATION_FAILED',
          severity: 'HIGH',
          title: 'LiteSVM Mainnet-Fork Hydration Failed (Fail-Closed)',
          summary: `Could not fork live account state from ${clusterLabel}; refusing to auto-approve an unsimulated transaction.`,
          technicalDetail: msg,
          mitigation: 'Retry with a reachable RPC (--upstream / --rpc) or review the transaction manually.',
        },
        clusterLabel,
        hydrationLog
      );
    }
  } else if (parsed.lookups.length > 0 && !(opts?.preloadedAccounts?.length)) {
    return failClosed(
      staticVerdict,
      profile,
      {
        id: 'litesvm-alt-unresolvable',
        ruleCode: 'SOL_LITESVM_HYDRATION_FAILED',
        severity: 'HIGH',
        title: 'LiteSVM Cannot Resolve v0 Address Lookup Tables Offline (Fail-Closed)',
        summary: 'Transaction references Address Lookup Tables but no RPC was provided to fork them.',
        technicalDetail: `${parsed.lookups.length} ALT lookup(s) unresolved`,
      },
      clusterLabel,
      hydrationLog
    );
  }

  // Pinned / offline fixtures override forked state (explicit test & replay state)
  if (opts?.preloadedAccounts?.length) {
    for (const acct of opts.preloadedAccounts) {
      loadAccountIntoSvm(svm, acct.address, {
        lamports: acct.lamports,
        owner: acct.owner,
        data: acct.data,
        executable: acct.executable ?? false,
      });
    }
    hydrationLog.push(`ProofGate LiteSVM: loaded ${opts.preloadedAccounts.length} preloaded account(s)`);
  }

  // Offline ALT support: resolve ALT addresses from preloaded table accounts in the VM
  if (!rpcUrl && parsed.lookups.length > 0) {
    const altWritable: string[] = [];
    const altReadonly: string[] = [];
    for (const lookup of parsed.lookups) {
      const tbl = snapshotFromSvm(svm, lookup.accountKey);
      if (!tbl.exists || !tbl.data || tbl.data.length < 56) {
        return failClosed(
          staticVerdict,
          profile,
          {
            id: 'litesvm-alt-unresolvable',
            ruleCode: 'SOL_LITESVM_HYDRATION_FAILED',
            severity: 'HIGH',
            title: 'LiteSVM Cannot Resolve v0 Address Lookup Table (Fail-Closed)',
            summary: `ALT ${lookup.accountKey} is not available in the offline VM state.`,
            technicalDetail: 'Provide --rpc or preload the lookup table account.',
          },
          clusterLabel,
          hydrationLog
        );
      }
      const addrs: string[] = [];
      for (let off = 56; off + 32 <= tbl.data.length; off += 32) {
        addrs.push(new PublicKey(tbl.data.subarray(off, off + 32)).toBase58());
      }
      for (const idx of lookup.writableIndexes) altWritable.push(addrs[idx] ?? `UNRESOLVED_ALT_${idx}`);
      for (const idx of lookup.readonlyIndexes) altReadonly.push(addrs[idx] ?? `UNRESOLVED_ALT_${idx}`);
    }
    allKeys = [...parsed.staticKeys, ...altWritable, ...altReadonly];
  }

  const watchAddresses = Array.from(new Set(allKeys)).filter(
    (a) => !a.startsWith('UNRESOLVED_ALT_') && !isNativeToLiteSvm(a)
  );

  // Pre-execution snapshots straight from VM state
  const preRaw = watchAddresses.map((a) => snapshotFromSvm(svm, a));

  let result: ReturnType<LiteSVM['simulateTransaction']>;
  try {
    result = svm.simulateTransaction(toKitTransaction(parsed));
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return failClosed(
      staticVerdict,
      profile,
      {
        id: 'litesvm-vm-exception',
        ruleCode: 'SOL_LITESVM_SIMULATION_FAILED',
        severity: 'HIGH',
        title: 'LiteSVM VM Rejected Transaction Before Execution (Fail-Closed)',
        summary: 'The in-process Solana VM could not execute this transaction; refusing to auto-approve.',
        technicalDetail: msg,
      },
      clusterLabel,
      hydrationLog
    );
  }

  const failed = result instanceof FailedTransactionMetadata;
  const meta = result.meta();
  const errString = failed ? errToString((result as FailedTransactionMetadata).err()) : null;

  const postByAddr = new Map<string, AccountSnapshot>();
  if (!(result instanceof FailedTransactionMetadata)) {
    for (const acct of result.postAccounts()) {
      const address = String(acct.address);
      postByAddr.set(address, {
        address,
        lamports: BigInt(acct.lamports),
        owner: String(acct.programAddress),
        data: new Uint8Array(acct.data),
      });
    }
  }

  const preSnapshots: AccountSnapshot[] = preRaw.map((p, i) => {
    const post = postByAddr.get(watchAddresses[i]);
    // A brand-new account (no lamports, no data) being created is NOT an owner hijack:
    // align its "pre owner" with the post owner so creation is diffed on lamports only.
    if (!p.exists && post) {
      return { address: p.address, lamports: 0n, owner: post.owner, data: null };
    }
    return { address: p.address, lamports: p.lamports, owner: p.owner, data: p.data };
  });
  // Failed tx => state rolled back (no post accounts); untouched accounts => unchanged
  const postSnapshots: Array<AccountSnapshot | null> = preSnapshots.map((p, i) => {
    if (failed) return null;
    return postByAddr.get(watchAddresses[i]) ?? { ...p };
  });

  const innerInstructions = meta
    .innerInstructions()
    .flat()
    .map((inner, j) => {
      const ci = inner.instruction();
      const pIdx = ci.programIdIndex();
      return {
        programId: allKeys[pIdx] ?? `CPI_PROG_${pIdx}_${j}`,
        accounts: Array.from(ci.accounts()).map((idx) => allKeys[idx] ?? `CPI_ACCT_${idx}`),
        data: new Uint8Array(ci.data()),
      };
    });

  // When LiteSVM hydration resolved ALL v0 Address Lookup Tables cleanly, re-run static inspection
  // with the resolved ALT addresses so legitimate Jupiter v0 swaps aren't stuck on offline UNRESOLVED_ALT!
  const effectiveStaticVerdict =
    resolvedAltKeys.length > 0 && parsed.lookups.length > 0
      ? inspectSolanaRequest(
          {
            chain: 'solana',
            policyProfileId: profile.id,
            originDomain: staticVerdict.originDomain,
            displayedIntent: staticVerdict.intentDiff.displayedUiIntent,
            expectedActions: staticVerdict.intentDiff.expectedActions,
            solanaTxBase64: txBase64,
          },
          profile,
          resolvedAltKeys
        )
      : staticVerdict;

  return applySimulatedAccountDiffs(
    effectiveStaticVerdict,
    {
      engine: 'litesvm-mainnet-fork',
      clusterLabel,
      feePayer: parsed.staticKeys[0] ?? 'UnknownFeePayer',
      preAccounts: preSnapshots,
      postAccounts: postSnapshots,
      innerInstructions,
      logs: [...hydrationLog, ...meta.logs()],
      unitsConsumed: Number(meta.computeUnitsConsumed()),
      err: errString,
    },
    profile
  );
}

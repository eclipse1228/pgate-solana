import { decodeFunctionData, parseAbi, type Hex } from 'viem';
import {
  canonicalJson,
  computePolicyHash,
  evaluateVerdict,
  resolveIncidents,
  SCOPE_BOUNDARY,
  sha256Hex,
} from '../policy.js';
import type {
  AssetDelta,
  AuthorityChange,
  InspectRequest,
  NormalizedVerdict,
  PolicyProfile,
  ThreatFinding,
  TraceNode,
} from '../schema.js';
import { KNOWN_PHISHING_DOMAINS, PHISHING_DOMAIN_COUNT } from './phishing-db.js';

const MAX_UINT256_THRESHOLD = (1n << 255n) - 1n;
const MAX_RECURSION_DEPTH = 4;

const EVM_ABI = parseAbi([
  'function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)',
  'function multiSend(bytes transactions)',
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 addedValue)',
  'function setApprovalForAll(address operator, bool approved)',
  'function transfer(address to, uint256 amount)',
  'function transferFrom(address from, address to, uint256 amount)',
  'function upgradeTo(address newImplementation)',
  'function upgradeToAndCall(address newImplementation, bytes data)',
  'function upgrade(address proxy, address implementation)',
  'function upgradeAndCall(address proxy, address implementation, bytes data)',
  'function changeAdmin(address newAdmin)',
  'function enableModule(address module)',
  'function swapOwner(address prevOwner, address oldOwner, address newOwner)',
  'function addOwnerWithThreshold(address owner, uint256 _threshold)',
  'function changeThreshold(uint256 _threshold)',
  'function setFallbackHandler(address handler)',
  'function setGuard(address guard)',
  'function transferOwnership(address newOwner)',
  'function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)',
]);

const KNOWN_SELECTOR_LABELS: Record<string, string> = {
  '0x6a761202': 'Safe::execTransaction',
  '0x8d80ff0a': 'Safe::multiSend',
  '0x095ea7b3': 'ERC20::approve',
  '0x39509351': 'ERC20::increaseAllowance',
  '0xa22cb465': 'ERC721/1155::setApprovalForAll',
  '0xa9059cbb': 'ERC20::transfer',
  '0x23b872dd': 'ERC20::transferFrom',
  '0x3659cfe6': 'Proxy::upgradeTo',
  '0x4f1ef286': 'Proxy::upgradeToAndCall',
  '0x99a88ec4': 'ProxyAdmin::upgrade',
  '0x9623609d': 'ProxyAdmin::upgradeAndCall',
  '0x8f283970': 'Proxy::changeAdmin',
  '0x610b5925': 'Safe::enableModule',
  '0xe318b52b': 'Safe::swapOwner',
  '0x0d582f13': 'Safe::addOwnerWithThreshold',
  '0x694e80c3': 'Safe::changeThreshold',
  '0xf08a0323': 'Safe::setFallbackHandler',
  '0xe19a9dd9': 'Safe::setGuard',
  '0xf2fde38b': 'Ownable::transferOwnership',
  '0xd505accf': 'ERC2612::permit',
  '0x2b67b570': 'Permit2::permitSingle',
  '0x2a2d80d1': 'Permit2::permitBatch',
  '0x30f28b7a': 'Permit2::permitTransferFrom',
  '0x137c29fe': 'Permit2::permitWitnessTransferFrom',
};

const PERMIT2_SELECTORS = new Set([
  '0x2b67b570',
  '0x2a2d80d1',
  '0x30f28b7a',
  '0x137c29fe',
]);

export function checkOriginPhishing(domain?: string): { suspicious: boolean; reason?: string } {
  if (!domain) return { suspicious: false };
  const raw = domain.trim();
  if (!raw) return { suspicious: false };

  let host = '';
  try {
    const parsed = new URL(raw.includes('://') ? raw : `https://${raw}`);
    if (parsed.username || parsed.password) {
      return {
        suspicious: true,
        reason: `Origin '${raw}' uses URL userinfo (@) credential-spoofing trick.`,
      };
    }
    host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    host = raw.toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  }

  // O(1) exact + parent-domain lookup across 1,780+ MIT-licensed MetaMask/Solana phishing domains
  const labels = host.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const candidate = labels.slice(i).join('.');
    if (KNOWN_PHISHING_DOMAINS.has(candidate)) {
      return {
        suspicious: true,
        reason: `Host '${host}' matches offline MIT Solana/Web3 phishing DB (${PHISHING_DOMAIN_COUNT.toLocaleString()} entries, matched '${candidate}').`,
      };
    }
  }
  if (host.includes('xn--')) {
    return {
      suspicious: true,
      reason: `Punycode / Unicode IDN homograph host '${host}' detected.`,
    };
  }
  const spoofPatterns = [
    /^app-safe\./,
    /safe.*verify/,
    /phantom.*claim/,
    /solana.*airdrop/,
    /metamask.*unlock/,
  ];
  if (spoofPatterns.some((re) => re.test(host))) {
    return {
      suspicious: true,
      reason: `Host '${host}' matches brand-impersonation lookalike heuristic.`,
    };
  }
  return { suspicious: false };
}

interface EvmEvalCtx {
  profile: PolicyProfile;
  findings: ThreatFinding[];
  authorityChanges: AuthorityChange[];
  assetDeltas: AssetDelta[];
  trace: TraceNode[];
  actualActions: string[];
  programIds: Set<string>;
}

/**
 * Unpacks Gnosis Safe MultiSend tight-packed sub-transactions:
 * [operation: uint8 (1B)] [to: address (20B)] [value: uint256 (32B)] [dataLen: uint256 (32B)] [data: bytes (dataLen)]
 */
function unpackSafeMultiSend(packedHex: Hex): {
  subTxs: Array<{
    operation: 0 | 1;
    to: string;
    value: bigint;
    data: Hex;
  }>;
  truncated: boolean;
} {
  const hex = packedHex.startsWith('0x') ? packedHex.slice(2) : packedHex;
  if (hex.length % 2 !== 0) return { subTxs: [], truncated: true };
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  const out: Array<{ operation: 0 | 1; to: string; value: bigint; data: Hex }> = [];
  let offset = 0;
  let truncated = false;
  while (offset < bytes.length) {
    if (out.length >= 32 || offset + 85 > bytes.length) {
      truncated = true;
      break;
    }
    const operation = bytes[offset] === 1 ? 1 : 0;
    offset += 1;
    const to =
      '0x' +
      Array.from(bytes.slice(offset, offset + 20))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    offset += 20;

    let value = 0n;
    for (let i = 0; i < 32; i++) value = (value << 8n) | BigInt(bytes[offset + i]);
    offset += 32;

    let dataLenBig = 0n;
    for (let i = 0; i < 32; i++) dataLenBig = (dataLenBig << 8n) | BigInt(bytes[offset + i]);
    offset += 32;

    const dataLen = Number(dataLenBig);
    if (!Number.isFinite(dataLen) || dataLen < 0 || offset + dataLen > bytes.length) {
      truncated = true;
      break;
    }
    const data =
      '0x' +
      Array.from(bytes.slice(offset, offset + dataLen))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    offset += dataLen;
    out.push({ operation, to, value, data: data as Hex });
  }
  return { subTxs: out, truncated };
}

/**
 * Recursive deterministic EVM calldata inspector.
 * Inspects top-level calls, Safe::execTransaction inner payloads (BOTH operation=0 CALL AND operation=1 DELEGATECALL!),
 * AND Safe::multiSend packed sub-transactions up to MAX_RECURSION_DEPTH!
 */
function inspectEvmCalldataRecursive(
  targetAddress: string,
  dataHex: Hex,
  operation: 0 | 1 | undefined,
  depth: number,
  ctx: EvmEvalCtx
): void {
  const { profile, findings, authorityChanges, assetDeltas, trace, actualActions, programIds } = ctx;
  const tag = depth > 0 ? `[Nested depth=${depth}] ` : '';
  programIds.add(targetAddress);

  if (operation === 1 && !profile.allowDelegatecall) {
    actualActions.push('DELEGATECALL');
    authorityChanges.push({
      targetAccount: targetAddress,
      authorityType: 'EVM:DELEGATECALL',
      newAuthority: targetAddress,
      irreversible: true,
      zeroBalanceDeltaMasking: true,
    });
    findings.push({
      id: `evm-delegatecall-d${depth}-${findings.length}`,
      ruleCode: 'EVM_SAFE_DELEGATECALL',
      severity: 'CRITICAL',
      title: `${tag}Bybit-Class Threat: DELEGATECALL Operation (operation=1)`,
      summary: `Executes external contract ${targetAddress.slice(0, 10)}… inside the multisig/wallet storage context.`,
      technicalDetail: 'DELEGATECALL allows overwriting slot 0 (proxy implementation) and draining all vault assets.',
      affectedAddress: targetAddress,
      zeroDeltaMasking: true,
      incidentId: 'bybit-safe-2025',
    });
  }

  if (!dataHex || dataHex.length < 10) return;
  if (depth > MAX_RECURSION_DEPTH) {
    findings.push({
      id: `evm-max-depth-${findings.length}`,
      ruleCode: 'EVM_RECURSION_DEPTH_EXCEEDED',
      severity: 'HIGH',
      title: 'Nested Calldata Exceeded Maximum Inspection Depth (Fail-Closed)',
      summary: 'Deeply nested multisig/multicall payload refused fail-closed.',
      technicalDetail: `Depth > ${MAX_RECURSION_DEPTH}`,
    });
    return;
  }

  const selector = dataHex.slice(0, 10).toLowerCase();

  try {
    const decoded = decodeFunctionData({ abi: EVM_ABI, data: dataHex });
    if (decoded.functionName === 'execTransaction') {
      const [innerTo, innerVal, innerData, innerOp] = decoded.args;
      const isDelegatecall = Number(innerOp) === 1;
      actualActions.push(
        isDelegatecall ? 'Safe::execTransaction(DELEGATECALL)' : 'Safe::execTransaction(CALL)'
      );
      trace.push({
        depth,
        program: 'Safe{Wallet} Multisig',
        programId: targetAddress,
        action: isDelegatecall ? 'execTransaction [DELEGATECALL]' : 'execTransaction [CALL]',
        target: innerTo,
        risk: isDelegatecall ? 'CRITICAL' : 'SAFE',
        detail: `${tag}Target ${innerTo} | value=${innerVal.toString()} wei | operation=${innerOp}`,
      });

      if (isDelegatecall) {
        assetDeltas.push({
          asset: 'Safe Multisig Treasury',
          symbol: 'ETH / ERC-20',
          delta: 'UI Preview: Routine Transfer — ACTUAL: FULL PROXY TAKEOVER',
          direction: 'UNLIMITED_EXPOSURE',
          hiddenRisk: 'DELEGATECALL overwrites Safe mastercopy/implementation with sweepETH/sweepERC20.',
        });
      }

      // RECURSIVELY inspect inner Safe payload EVEN WHEN operation == 0 (CALL)!
      inspectEvmCalldataRecursive(
        innerTo,
        innerData,
        isDelegatecall ? 1 : 0,
        depth + 1,
        ctx
      );
      return;
    }

    if (decoded.functionName === 'multiSend') {
      const [packedBytes] = decoded.args;
      const { subTxs, truncated } = unpackSafeMultiSend(packedBytes);
      actualActions.push(`Safe::multiSend(${subTxs.length} sub-txs)`);
      trace.push({
        depth,
        program: 'Safe MultiSend',
        programId: targetAddress,
        action: `multiSend(${subTxs.length}${truncated ? '+TRUNCATED' : ''})`,
        risk: truncated || subTxs.some((s) => s.operation === 1) ? 'CRITICAL' : 'WARN',
        detail: `${tag}Unpacked ${subTxs.length} batched Safe sub-transaction(s)${truncated ? ' (trailing/excess bytes rejected fail-closed)' : ''}`,
      });
      if (subTxs.length === 0 || truncated) {
        findings.push({
          id: `evm-multisend-empty-${findings.length}`,
          ruleCode: 'EVM_MULTISEND_UNPARSEABLE',
          severity: 'CRITICAL',
          title: 'Truncated or Excess Safe MultiSend Batch (>32 Sub-Txs / Trailing Bytes — Fail-Closed)',
          summary: 'MultiSend packed bytes contained trailing bytes or exceeded max 32 sub-transactions.',
          technicalDetail: 'Fail-closed prevents hiding a malicious call past the sub-tx parsing cap.',
        });
      }
      for (const sub of subTxs) {
        inspectEvmCalldataRecursive(sub.to, sub.data, sub.operation, depth + 1, ctx);
      }
      return;
    }

    if (decoded.functionName === 'approve' || decoded.functionName === 'increaseAllowance') {
      const [spender, amount] = decoded.args;
      const unlimited = amount >= MAX_UINT256_THRESHOLD;
      const fn = decoded.functionName;
      actualActions.push(unlimited ? `ERC20::${fn}(MAX_UINT256)` : `ERC20::${fn}`);
      authorityChanges.push({
        targetAccount: targetAddress,
        authorityType: 'ERC20:Allowance',
        newAuthority: spender,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      assetDeltas.push({
        asset: `ERC-20 (${targetAddress.slice(0, 8)}…)`,
        symbol: 'ERC-20',
        delta: unlimited ? 'UNLIMITED (uint256.max)' : amount.toString(),
        direction: unlimited ? 'UNLIMITED_EXPOSURE' : 'UNCHANGED',
      });
      if (unlimited) {
        findings.push({
          id: `evm-unlimited-approve-d${depth}-${findings.length}`,
          ruleCode: 'EVM_UNLIMITED_APPROVE',
          severity: 'CRITICAL',
          title: `${tag}Unlimited ERC-20 Allowance (${fn} uint256.max)`,
          summary: `Grants ${spender.slice(0, 10)}… infinite spend permission with $0 immediate transfer.`,
          technicalDetail: 'Use exact-amount approval rather than type(uint256).max.',
          affectedAddress: spender,
          zeroDeltaMasking: true,
          incidentId: 'eip7702-2025',
        });
      }
      trace.push({
        depth,
        program: 'ERC-20 Token',
        programId: targetAddress,
        action: unlimited ? `${fn}(MAX_UINT256)` : fn,
        target: spender,
        risk: unlimited ? 'CRITICAL' : 'WARN',
        detail: `${tag}Spender ${spender} approved for ${unlimited ? 'UNLIMITED' : amount.toString()}`,
      });
      return;
    }

    if (decoded.functionName === 'permit') {
      const [, spender, value] = decoded.args;
      actualActions.push('ERC2612::permit');
      authorityChanges.push({
        targetAccount: targetAddress,
        authorityType: 'ERC2612:PermitAllowance',
        newAuthority: spender,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `evm-erc2612-permit-d${depth}-${findings.length}`,
        ruleCode: 'EVM_ERC2612_PERMIT',
        severity: 'CRITICAL',
        title: `${tag}ERC-2612 Permit Allowance Call (${value >= MAX_UINT256_THRESHOLD ? 'UNLIMITED' : value.toString()})`,
        summary: `Submits EIP-2612 permit granting ${spender.slice(0, 10)}… token spend rights.`,
        technicalDetail: 'Blocks permit-based allowance drains.',
        affectedAddress: spender,
        zeroDeltaMasking: true,
        incidentId: 'eip7702-2025',
      });
      trace.push({
        depth,
        program: 'ERC-2612 Permit',
        programId: targetAddress,
        action: 'permit',
        target: spender,
        risk: 'CRITICAL',
        detail: `${tag}Permit spender=${spender} value=${value.toString()}`,
      });
      return;
    }

    if (decoded.functionName === 'setApprovalForAll') {
      const [operator, approved] = decoded.args;
      actualActions.push(`NFT::setApprovalForAll(${approved})`);
      if (approved) {
        authorityChanges.push({
          targetAccount: targetAddress,
          authorityType: 'ERC721/1155:Operator',
          newAuthority: operator,
          irreversible: false,
          zeroBalanceDeltaMasking: true,
        });
        findings.push({
          id: `evm-approval-all-d${depth}-${findings.length}`,
          ruleCode: 'EVM_SET_APPROVAL_FOR_ALL',
          severity: 'CRITICAL',
          title: `${tag}Unrestricted NFT Collection Operator Approval (setApprovalForAll)`,
          summary: `Operator ${operator.slice(0, 10)}… can transfer EVERY token in collection ${targetAddress.slice(0, 10)}….`,
          technicalDetail: 'Classic drainer pattern with zero balance change on signature.',
          affectedAddress: operator,
          zeroDeltaMasking: true,
          incidentId: 'eip7702-2025',
        });
      }
      trace.push({
        depth,
        program: 'ERC-721/1155',
        programId: targetAddress,
        action: `setApprovalForAll(${approved})`,
        target: operator,
        risk: approved ? 'CRITICAL' : 'SAFE',
        detail: `${tag}Operator ${operator} set to ${approved}`,
      });
      return;
    }

    if (
      decoded.functionName === 'upgradeTo' ||
      decoded.functionName === 'upgradeToAndCall' ||
      decoded.functionName === 'upgrade' ||
      decoded.functionName === 'upgradeAndCall' ||
      decoded.functionName === 'changeAdmin' ||
      decoded.functionName === 'enableModule' ||
      decoded.functionName === 'swapOwner' ||
      decoded.functionName === 'addOwnerWithThreshold' ||
      decoded.functionName === 'changeThreshold' ||
      decoded.functionName === 'setFallbackHandler' ||
      decoded.functionName === 'setGuard' ||
      decoded.functionName === 'transferOwnership'
    ) {
      const fn = decoded.functionName;
      const targetAddr =
        fn === 'swapOwner'
          ? String(decoded.args[2])
          : fn === 'upgrade' || fn === 'upgradeAndCall'
            ? String(decoded.args[1])
            : String(decoded.args[0] ?? 'Unknown');
      actualActions.push(`Admin::${fn}`);
      authorityChanges.push({
        targetAccount: targetAddress,
        authorityType: `EVM:${fn}`,
        newAuthority: targetAddr,
        irreversible: true,
        zeroBalanceDeltaMasking: true,
      });
      findings.push({
        id: `evm-admin-d${depth}-${findings.length}`,
        ruleCode: `EVM_${fn.toUpperCase()}`,
        severity: 'CRITICAL',
        title: `${tag}Critical Contract Governance / Multisig Mutation (${fn})`,
        summary: `Mutates admin/module/owner/guard/proxy of ${targetAddress.slice(0, 10)}… → ${targetAddr.slice(0, 10)}….`,
        technicalDetail: 'Directly enables full treasury sweep on proxy or Safe multisig contracts.',
        affectedAddress: targetAddr,
        zeroDeltaMasking: true,
        incidentId: 'bybit-safe-2025',
      });
      trace.push({
        depth,
        program: 'Proxy / Governance',
        programId: targetAddress,
        action: fn,
        target: targetAddr,
        risk: 'CRITICAL',
        detail: `${tag}${fn}(${targetAddr})`,
      });
      return;
    }

    if (decoded.functionName === 'transfer' || decoded.functionName === 'transferFrom') {
      const to =
        decoded.functionName === 'transferFrom' ? String(decoded.args[1]) : String(decoded.args[0]);
      const amount =
        decoded.functionName === 'transferFrom' ? decoded.args[2] : decoded.args[1];
      actualActions.push(`ERC20::${decoded.functionName}`);
      assetDeltas.push({
        asset: `ERC-20 (${targetAddress.slice(0, 8)}…)`,
        symbol: 'ERC-20',
        delta: `-${amount.toString()} raw units`,
        direction: 'OUT',
      });
      trace.push({
        depth,
        program: 'ERC-20 Token',
        programId: targetAddress,
        action: decoded.functionName,
        target: to,
        risk: 'SAFE',
        detail: `${tag}${decoded.functionName} ${amount.toString()} → ${to}`,
      });
      return;
    }
  } catch {
    const label = KNOWN_SELECTOR_LABELS[selector] ?? `UnknownSelector(${selector})`;
    actualActions.push(label);
    if (PERMIT2_SELECTORS.has(selector)) {
      findings.push({
        id: `evm-permit2-call-d${depth}-${findings.length}`,
        ruleCode: 'EVM_PERMIT2_CALLDATA',
        severity: 'CRITICAL',
        title: `${tag}Permit2 Allowance / Witness Transfer Call (${label})`,
        summary: `Calldata invokes Uniswap Permit2 (${label}).`,
        technicalDetail: `Selector ${selector}`,
        zeroDeltaMasking: true,
        incidentId: 'eip7702-2025',
      });
    } else if (!profile.allowUnknownPrograms) {
      // Fail-closed on unrecognized calldata under strict institutional policies!
      findings.push({
        id: `evm-unknown-sel-d${depth}-${findings.length}`,
        ruleCode: 'EVM_UNKNOWN_CALLDATA_SELECTOR',
        severity: 'HIGH',
        title: `${tag}Unrecognized EVM Function Selector ${selector} (Fail-Closed)`,
        summary: `Policy '${profile.name}' refuses opaque calldata (${selector}) on ${targetAddress.slice(0, 10)}….`,
        technicalDetail: 'Prevents obfuscated fallback/delegatecall proxy attacks under fail-closed custody policies.',
        affectedAddress: targetAddress,
      });
    }
    trace.push({
      depth,
      program: 'EVM Contract',
      programId: targetAddress,
      action: label,
      risk: PERMIT2_SELECTORS.has(selector) || !profile.allowUnknownPrograms ? 'CRITICAL' : 'WARN',
      detail: `${tag}Raw selector ${selector} (${(dataHex.length - 2) / 2} bytes)`,
    });
  }
}

export function inspectEvmRequest(
  req: InspectRequest,
  profile: PolicyProfile
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const evm = req.evmTx;
  const payloadHash = sha256Hex(
    canonicalJson({
      originDomain: req.originDomain ?? null,
      displayedIntent: req.displayedIntent ?? null,
      expectedActions: req.expectedActions ?? [],
      evmTx: evm ?? null,
    })
  );

  const ctx: EvmEvalCtx = {
    profile,
    findings: [],
    authorityChanges: [],
    assetDeltas: [],
    trace: [],
    actualActions: [],
    programIds: new Set<string>(),
  };

  // 1. Origin domain check (PhishDestroy CC0)
  const originCheck = checkOriginPhishing(req.originDomain);
  if (originCheck.suspicious) {
    ctx.findings.push({
      id: 'evm-phish-origin',
      ruleCode: 'EVM_PHISHING_ORIGIN_DOMAIN',
      severity: 'CRITICAL',
      title: `Phishing Origin Blocked: ${req.originDomain}`,
      summary: originCheck.reason!,
      technicalDetail: 'Checked offline against PhishDestroy (CC0) blocklist and IDN homograph rules.',
      affectedAddress: req.originDomain,
      incidentId: 'bybit-safe-2025',
    });
  }

  if (!evm) {
    ctx.findings.push({
      id: 'evm-missing',
      ruleCode: 'EVM_MISSING_PAYLOAD',
      severity: 'CRITICAL',
      title: 'Missing EVM Transaction Payload (Fail-Closed)',
      summary: 'No EVM calldata, Safe transaction, or EIP-7702 authorization was supplied.',
      technicalDetail: 'ProofGate fails closed on incomplete inputs.',
    });
    const { verdict, riskScore } = evaluateVerdict(ctx.findings, profile);
    return {
      verdict,
      chain: 'evm',
      policyProfileId: profile.id,
      policyHash,
      payloadHash,
      headline: 'REJECTED: Missing EVM transaction payload',
      oneLineReason: ctx.findings[0].summary,
      riskScore,
      offlineDeterministic: true,
      llmUsedInVerdict: false,
      failClosed: true,
      latencyMs: Number((performance.now() - started).toFixed(3)),
      originDomain: req.originDomain,
      intentDiff: {
        displayedUiIntent: req.displayedIntent ?? 'EVM Transaction',
        actualExecutedSummary: 'Missing payload',
        mismatchDetected: true,
        expectedActions: req.expectedActions ?? [],
        actualActions: [],
        hiddenActions: ['MISSING_PAYLOAD'],
      },
      assetDeltas: ctx.assetDeltas,
      authorityChanges: ctx.authorityChanges,
      findings: ctx.findings,
      trace: ctx.trace,
      programIds: [],
      incidentMatches: resolveIncidents(ctx.findings),
      scopeBoundary: SCOPE_BOUNDARY,
    };
  }

  ctx.programIds.add(evm.to);

  // 2. ERC-7730 Clear-Signing Context Gate (when explicitly provided on institutional profiles)
  if (evm.erc7730Context) {
    const ctx7730 = evm.erc7730Context;
    const addrMatches = ctx7730.address.toLowerCase() === evm.to.toLowerCase();
    const chainMatches =
      evm.chainId === undefined || ctx7730.chainId === evm.chainId;
    if (!ctx7730.verified || !addrMatches || !chainMatches) {
      ctx.findings.push({
        id: 'evm-erc7730-context-mismatch',
        ruleCode: 'EVM_ERC7730_CONTEXT_MISMATCH',
        severity: 'HIGH',
        title: 'ERC-7730 Clear-Signing Context Unverified or Target Mismatch',
        summary: `ERC-7730 descriptor context (chain=${ctx7730.chainId}, addr=${ctx7730.address.slice(0, 10)}…, verified=${ctx7730.verified}) does not bind to tx target ${evm.to.slice(0, 10)}….`,
        technicalDetail:
          'Ledger ERC-7730 v2 rule: wallet must verify descriptor context (chainId + address) before trusting human-readable clear-signing labels.',
        affectedAddress: evm.to,
      });
    }
  }

  // 2b. Blind eth_sign check
  if (evm.rawMethod === 'eth_sign') {
    ctx.actualActions.push('eth_sign(RAW_HASH)');
    ctx.findings.push({
      id: 'evm-eth-sign',
      ruleCode: 'EVM_BLIND_ETH_SIGN',
      severity: 'CRITICAL',
      title: 'Legacy Blind eth_sign Request Blocked',
      summary: 'eth_sign signs an arbitrary 32-byte hash that can authorize any transaction or Permit.',
      technicalDetail: 'Modern wallets and institutional policies unconditionally reject raw eth_sign.',
      incidentId: 'eip7702-2025',
    });
  }

  // 3. EIP-7702 Type-4 Authorization Tuple
  if (evm.eip7702Authorization) {
    const auth = evm.eip7702Authorization;
    ctx.actualActions.push(`EIP7702::SetCode(${auth.address.slice(0, 10)}…)`);
    ctx.authorityChanges.push({
      targetAccount: evm.from ?? 'SignerEOA',
      authorityType: 'EIP-7702:EOACodeDelegation',
      newAuthority: auth.address,
      irreversible: false,
      zeroBalanceDeltaMasking: true,
    });
    const chainAgnostic = auth.chainId === 0;
    ctx.findings.push({
      id: 'evm-eip7702',
      ruleCode: chainAgnostic ? 'EVM_EIP7702_CHAIN_AGNOSTIC' : 'EVM_EIP7702_DELEGATION',
      severity: 'CRITICAL',
      title: chainAgnostic
        ? 'EIP-7702 Chain-Agnostic Delegation (Replayable Across ALL EVM Chains!)'
        : 'EIP-7702 Persistent EOA Code Delegation ($0 Initial Balance Delta)',
      summary: `Type-4 authorization attaches contract ${auth.address.slice(0, 10)}… directly onto signer EOA${chainAgnostic ? ' with chainId=0 (replayable on every EVM chain)' : ''}.`,
      technicalDetail:
        'Over 97% of early EIP-7702 delegations were sweeper drainers (Wintermute / GoPlus). Simulation displays $0 moved on the authorization step.',
      affectedAddress: auth.address,
      zeroDeltaMasking: true,
      incidentId: 'eip7702-2025',
      mitigation: 'Reject EIP-7702 authorization tuples unless the delegator contract is explicitly allowlisted.',
    });
    ctx.assetDeltas.push({
      asset: 'EOA Full Control',
      symbol: 'ETH / ERC-20',
      delta: '$0.00 Preview — ENTIRE EOA DELEGATED',
      direction: 'UNLIMITED_EXPOSURE',
      hiddenRisk: `Delegator ${auth.address.slice(0, 10)}… gains persistent execution authority over all assets in EOA.`,
    });
    ctx.trace.push({
      depth: 0,
      program: 'EIP-7702 Type-4 Tx',
      programId: auth.address,
      action: `AuthorizeCode(chainId=${auth.chainId})`,
      target: auth.address,
      risk: 'CRITICAL',
      detail: `Delegates EOA code → ${auth.address} (nonce=${auth.nonce})`,
    });
  }

  // 4. EIP-712 Typed Data (SafeTx — actual Bybit signing format! + Permit / Permit2 / Seaport)
  if (evm.typedDataPrimaryType) {
    const pt = evm.typedDataPrimaryType;
    const msg = evm.typedDataMessage ?? {};
    if (pt === 'SafeTx') {
      const safeOp = Number(msg.operation ?? 0) === 1 ? 1 : 0;
      const safeTo = String(msg.to ?? evm.to);
      const safeData = String(msg.data ?? '0x') as Hex;
      ctx.actualActions.push(safeOp === 1 ? 'EIP712::SafeTx(DELEGATECALL)' : 'EIP712::SafeTx(CALL)');
      inspectEvmCalldataRecursive(safeTo, safeData, safeOp, 0, ctx);
    } else if (
      pt === 'Permit' ||
      pt === 'PermitSingle' ||
      pt === 'PermitBatch' ||
      pt === 'PermitTransferFrom' ||
      pt === 'PermitWitnessTransferFrom' ||
      pt === 'PermitBatchTransferFrom' ||
      pt === 'OrderComponents'
    ) {
      const spender = String(msg.spender ?? msg.offerer ?? 'UnknownSpender');
      ctx.actualActions.push(`EIP712::${pt}`);
      ctx.authorityChanges.push({
        targetAccount: evm.from ?? 'SignerWallet',
        authorityType: `EIP712:${pt}`,
        newAuthority: spender,
        irreversible: false,
        zeroBalanceDeltaMasking: true,
      });
      ctx.findings.push({
        id: 'evm-permit-sig',
        ruleCode: 'EVM_PERMIT2_OFFCHAIN_APPROVAL',
        severity: 'CRITICAL',
        title: `Off-Chain ${pt} Signature Grants Asset Transfer / Spend Rights ($0 Balance Delta)`,
        summary: `Grants ${spender.slice(0, 10)}… spend/order authority via off-chain EIP-712 ${pt} signature with zero on-chain preview delta.`,
        technicalDetail: 'Permit/Permit2/Seaport signature phishing caused $83.85M in EVM losses in 2025 (SlowMist).',
        affectedAddress: spender,
        zeroDeltaMasking: true,
        incidentId: 'eip7702-2025',
      });
      ctx.assetDeltas.push({
        asset: `EIP-712 ${pt} Exposure`,
        symbol: 'ERC-20 / NFT',
        delta: 'UNLIMITED / PERMITTED SPEND',
        direction: 'UNLIMITED_EXPOSURE',
        hiddenRisk: `Spender ${spender.slice(0, 10)}… can execute off-chain signature immediately.`,
      });
      ctx.trace.push({
        depth: 0,
        program: 'EIP-712 TypedData',
        action: pt,
        target: spender,
        risk: 'CRITICAL',
        detail: `Off-chain ${pt} → ${spender}`,
      });
    }
  }

  // 5. Recursive Calldata Inspection
  const dataHex = (evm.data || '0x').trim() as Hex;
  if (dataHex.length >= 10 || evm.operation === 1) {
    inspectEvmCalldataRecursive(evm.to, dataHex, evm.operation, 0, ctx);
  } else if (evm.valueWei) {
    try {
      const valBig = BigInt(evm.valueWei);
      if (valBig > 0n) {
        const eth = Number(valBig) / 1e18;
        ctx.actualActions.push('ETH::Transfer');
        ctx.assetDeltas.push({
          asset: 'Native ETH',
          symbol: 'ETH',
          delta: `-${eth.toFixed(4)} ETH`,
          direction: 'OUT',
        });
        ctx.trace.push({
          depth: 0,
          program: 'EVM Native',
          action: 'Transfer',
          target: evm.to,
          risk: 'SAFE',
          detail: `Native transfer ${eth.toFixed(4)} ETH → ${evm.to}`,
        });
      }
    } catch {
      ctx.findings.push({
        id: 'evm-bad-value',
        ruleCode: 'EVM_MALFORMED_VALUE',
        severity: 'CRITICAL',
        title: 'Malformed EVM valueWei Field (Fail-Closed)',
        summary: `Could not parse valueWei='${evm.valueWei}' as uint256.`,
        technicalDetail: 'Fail-closed against malformed numeric fields.',
      });
    }
  }

  // 6. Intent vs Calldata Diff (strict normalized match)
  const expected = req.expectedActions ?? [];
  const hiddenActions =
    expected.length > 0
      ? ctx.actualActions.filter(
          (a) => !expected.some((e) => a.toLowerCase() === e.toLowerCase())
        )
      : [];

  if (hiddenActions.length > 0) {
    ctx.findings.push({
      id: 'evm-intent-mismatch',
      ruleCode: 'INTENT_PAYLOAD_MISMATCH',
      severity: 'CRITICAL',
      title: 'UI-vs-Calldata Lie Detected (Pixels ≠ Signed Hash)',
      summary: `Frontend displayed [${expected.join(', ')}] while actual signed calldata executes [${hiddenActions.join(', ')}].`,
      technicalDetail: 'Deterministic pre-sign diff catches Bybit-style frontend injection before hardware/MPC signature.',
      zeroDeltaMasking: true,
      incidentId: 'bybit-safe-2025',
    });
  }

  const { verdict, riskScore } = evaluateVerdict(ctx.findings, profile);
  const incidentMatches = resolveIncidents(ctx.findings);

  return {
    verdict,
    chain: 'evm',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline:
      verdict === 'REJECT'
        ? `REJECTED: ${ctx.findings[0]?.title ?? 'Critical EVM pre-sign violation'}`
        : verdict === 'HOLD'
          ? `HOLD: ${ctx.findings[0]?.title ?? 'EVM warning requires review'}`
          : `ALLOWED: EVM payload passed ${profile.name}`,
    oneLineReason:
      ctx.findings[0]?.summary ?? 'No delegatecall, EIP-7702, unlimited approval, or phishing origin detected.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    latencyMs: Number((performance.now() - started).toFixed(3)),
    originDomain: req.originDomain,
    intentDiff: {
      displayedUiIntent: req.displayedIntent ?? 'EVM Transaction',
      actualExecutedSummary: ctx.actualActions.join(' → ') || 'Native ETH transfer',
      mismatchDetected: hiddenActions.length > 0 || ctx.authorityChanges.length > 0,
      expectedActions: expected,
      actualActions: ctx.actualActions,
      hiddenActions:
        hiddenActions.length > 0
          ? hiddenActions
          : ctx.authorityChanges.map((c) => `${c.authorityType} → ${c.newAuthority.slice(0, 10)}…`),
    },
    assetDeltas: ctx.assetDeltas,
    authorityChanges: ctx.authorityChanges,
    findings: ctx.findings,
    trace: ctx.trace,
    programIds: Array.from(ctx.programIds),
    incidentMatches,
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

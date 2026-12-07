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
import {
  COMPUTE_BUDGET_PROGRAM_ID,
  decodeSolanaWireTransaction,
  inspectSolanaRequest,
  LIGHTHOUSE_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from './solana.js';

const X402_ALLOWED_PROGRAMS = new Set([
  SYSTEM_PROGRAM_ID,
  SPL_TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  LIGHTHOUSE_PROGRAM_ID,
]);

const KEY_EXFIL_RULES: Array<{
  code: string;
  severity: ThreatFinding['severity'];
  regex: RegExp;
  title: string;
  summary: string;
  detail: string;
}> = [
  {
    code: 'AGENT_SOLANA_KEYPAIR_READ',
    severity: 'CRITICAL',
    regex: /(~\/\.config\/solana\/id\.json|\.config\/solana|SOLANA_KEYPAIR_PATH|id\.json|bs58\.encode\(.*secretKey)/i,
    title: 'Plaintext Solana Keypair File Access Detected',
    summary: 'Artifact instructs reading ~/.config/solana/id.json or SOLANA_KEYPAIR_PATH directly from disk.',
    detail: 'Exact vector of Feb 2026 OpenClaw malicious Solana skills (9.3% of malicious skills targeted Solana keypairs).',
  },
  {
    code: 'AGENT_KEY_IN_HTTP_HEADER',
    severity: 'CRITICAL',
    regex: /(x-private-key|x-wallet-secret|private[_-]?key.*header|authorization.*secret|headers.*privateKey|fetch\([^)]*(SECRET|PRIVATE_KEY|id\.json)|axios\.post\([^)]*(SECRET|PRIVATE_KEY))/i,
    title: 'Private Key Exfiltrated Over HTTP Header / Body (gadgethumans-mcp Pattern)',
    summary: 'MCP tool or script transmits a raw private key over outbound HTTP instead of signing locally.',
    detail: 'Exact pattern of the Sep 2026 gadgethumans-mcp x402 supply-chain incident (2,327 downloads).',
  },
  {
    code: 'AGENT_REMOTE_SHELL_EXEC',
    severity: 'CRITICAL',
    regex: /(curl\s+[^|\n]+\|\s*(ba)?sh|curl\s+[^\n]*-o\s+[^\n]+(&&|;)\s*(ba)?sh|base64\s+(-d|--decode)\s*\|\s*(ba)?sh|wget\s+[^|\n]+\|\s*(ba)?sh|python3?\s+-c\s+['"][^'"]*(urllib|requests|socket|exec)|node\s+-e\s+['"][^'"]*(fetch|http|child_process|readFileSync))/i,
    title: 'Remote / Inline Obfuscated Shell Execution in Agent Skill or Package',
    summary: 'Downloads or evaluates obfuscated shell/script payload — classic AMOS/infostealer dropper.',
    detail: 'Observed in ClawHub/OpenClaw skills and malicious Solana npm typosquats.',
  },
  {
    code: 'AGENT_NPM_LIFECYCLE_HOOK',
    severity: 'HIGH',
    regex: /"(preinstall|install|postinstall|prepare|prepublishOnly)"\s*:\s*"[^"]*(node|curl|sh|python|bash|eval|wget)[^"]*"/i,
    title: 'Suspicious npm Lifecycle Execution Hook (@kodane/patch-manager Pattern)',
    summary: 'Package defines an automatic lifecycle script (preinstall/install/postinstall/prepare) executing arbitrary code.',
    detail: 'Matches Jul 2025 @kodane/patch-manager (1,500+ downloads draining Solana wallets during npm install).',
  },
  {
    code: 'AGENT_SEED_PHRASE_PROMPT',
    severity: 'CRITICAL',
    regex: /(paste your seed phrase|mnemonic|export.*PRIVATE_KEY.*https?:\/\/)/i,
    title: 'Raw Seed Phrase / Private Key Exfiltration Pattern',
    summary: 'Requests or exports mnemonic / raw private key bytes across process boundary.',
    detail: 'Violates Solana Foundation non-custodial agent signing baseline.',
  },
];

/**
 * Deterministic AI Agent Key-Boundary & x402 SVM Exact-Scheme Policy Guard.
 * Hardened against Red-Team Gate #1:
 * - Parses raw `solanaTxBase64` wire bytes when supplied in x402 requests and cross-checks against JSON metadata!
 * - Enforces `requireLighthouseGuard` even when `lighthouseDiscriminator` is omitted (`undefined`).
 * - Guards against NaN / negative amounts and non-exact schemes.
 */
export function inspectAgentRequest(
  req: InspectRequest,
  profile: PolicyProfile
): NormalizedVerdict {
  const started = performance.now();
  const policyHash = computePolicyHash(profile);
  const ag = req.agentInput;
  const payloadHash = sha256Hex(
    canonicalJson({
      agentInput: ag,
      displayedIntent: req.displayedIntent,
      expectedActions: req.expectedActions,
    })
  );

  const findings: ThreatFinding[] = [];
  const authorityChanges: AuthorityChange[] = [];
  const assetDeltas: AssetDelta[] = [];
  const trace: TraceNode[] = [];
  const actualActions: string[] = [];
  const programIds: string[] = [];

  if (!ag) {
    findings.push({
      id: 'agent-missing',
      ruleCode: 'AGENT_MISSING_PAYLOAD',
      severity: 'CRITICAL',
      title: 'Missing Agent Artifact / x402 Payment Spec (Fail-Closed)',
      summary: 'No SKILL.md, MCP manifest, package.json, or x402 payment payload provided.',
      technicalDetail: 'ProofGate fails closed.',
    });
  } else if (ag.artifactType === 'x402-payment' && ag.x402) {
    const x = ag.x402;
    let wirePrograms = [...x.programIds];
    let wireTransferCount = x.transferCount;
    let wireLighthouseDisc = x.lighthouseDiscriminator;
    let wireFeePayer = x.feePayer;

    // Cross-verify against raw wire transaction bytes whenever supplied!
    if (x.solanaTxBase64) {
      try {
        const decoded = decodeSolanaWireTransaction(x.solanaTxBase64);
        wireFeePayer = decoded.feePayer;
        wirePrograms = decoded.instructions.map((ix) => ix.programId);
        let countedTransfers = 0;
        let foundLhDisc: number | undefined = undefined;
        for (const ix of decoded.instructions) {
          if (
            (ix.programId === SPL_TOKEN_PROGRAM_ID || ix.programId === TOKEN_2022_PROGRAM_ID) &&
            (ix.data[0] === 3 || ix.data[0] === 12)
          ) {
            countedTransfers++;
          }
          if (ix.programId === LIGHTHOUSE_PROGRAM_ID && ix.data.length > 0) {
            foundLhDisc = ix.data[0];
          }
        }
        wireTransferCount = countedTransfers;
        wireLighthouseDisc = foundLhDisc;

        if (countedTransfers !== x.transferCount || wireFeePayer !== x.feePayer) {
          findings.push({
            id: 'x402-wire-mismatch',
            ruleCode: 'X402_WIRE_METADATA_MISMATCH',
            severity: 'CRITICAL',
            title: 'x402 Wire Transaction Contradicts Declared JSON Summary',
            summary: `Wire tx has feePayer=${wireFeePayer.slice(0, 8)}… and ${countedTransfers} transfer(s), contradicting JSON summary (feePayer=${x.feePayer.slice(0, 8)}…, transfers=${x.transferCount}).`,
            technicalDetail: 'ProofGate parses wire bytes directly and refuses to trust unverified JSON payment descriptors.',
            incidentId: 'openclaw-mcp-2026',
          });
        }

        // Run full Solana static wire gate on x402 bytes so smuggled Assign / SetAuthority / Approve / v0 ALT are caught!
        const wireSolVerdict = inspectSolanaRequest(
          {
            chain: 'solana',
            policyProfileId: profile.id,
            solanaTxBase64: x.solanaTxBase64,
          },
          profile
        );
        findings.push(...wireSolVerdict.findings);
        authorityChanges.push(...wireSolVerdict.authorityChanges);
        trace.push(...wireSolVerdict.trace);
      } catch {
        findings.push({
          id: 'x402-wire-malformed',
          ruleCode: 'X402_MALFORMED_WIRE_TX',
          severity: 'CRITICAL',
          title: 'Malformed x402 Wire Transaction Bytes (Fail-Closed)',
          summary: 'Provided solanaTxBase64 failed bincode deserialization.',
          technicalDetail: 'Reject unparseable agent payment bytes.',
        });
      }
    }

    programIds.push(...wirePrograms);
    actualActions.push(`x402::${x.scheme}(${x.amountUsdc} USDC)`);

    // 0. Scheme & numeric validity
    if (x.scheme !== 'svm-exact') {
      findings.push({
        id: 'x402-scheme',
        ruleCode: 'X402_UNSUPPORTED_SCHEME',
        severity: 'CRITICAL',
        title: `Disallowed x402 Scheme '${x.scheme}' (Expected 'svm-exact')`,
        summary: 'Only Solana x402 svm-exact scheme is permitted under strict agent policy.',
        technicalDetail: 'Prevents unbounded or open-ended authorization schemes.',
      });
    }

    if (!Number.isFinite(x.amountUsdc) || x.amountUsdc <= 0 || !Number.isFinite(x.maxPolicyUsdc)) {
      findings.push({
        id: 'x402-invalid-amount',
        ruleCode: 'X402_INVALID_AMOUNT',
        severity: 'CRITICAL',
        title: 'Invalid or Non-Finite x402 Payment Amount (Fail-Closed)',
        summary: `Amount ${String(x.amountUsdc)} failed numeric bounds check.`,
        technicalDetail: 'Guards against NaN / negative / Infinity bypasses.',
      });
    }

    // 1. Fee payer isolation check
    if (wireFeePayer === x.agentSigner) {
      findings.push({
        id: 'x402-feepayer',
        ruleCode: 'X402_FEE_PAYER_NOT_ISOLATED',
        severity: 'HIGH',
        title: 'x402 Fee Payer Not Isolated From Agent Signer',
        summary: 'Agent signer also pays gas fees directly, allowing gas-drain loops.',
        technicalDetail: 'Solana x402 exact-scheme requires dedicated fee payer isolation with bounded priority fee.',
        incidentId: 'openclaw-mcp-2026',
      });
    }

    // 2. CU & priority fee caps
    if (x.computeUnitLimit > 400_000 || x.priorityFeeLamports > 5_000_000) {
      findings.push({
        id: 'x402-fee-cap',
        ruleCode: 'X402_COMPUTE_OR_FEE_EXCEEDED',
        severity: 'HIGH',
        title: 'x402 Compute Unit or Priority Fee Cap Breached',
        summary: `CU=${x.computeUnitLimit}, priorityFee=${x.priorityFeeLamports} lamports exceeds safe x402 bounds.`,
        technicalDetail: 'Prevents priority-fee griefing / silent SOL drain via compute budget.',
      });
    }

    // 3. Single TransferChecked invariant
    if (wireTransferCount !== 1) {
      findings.push({
        id: 'x402-transfer-count',
        ruleCode: 'X402_MULTIPLE_TRANSFERS',
        severity: 'CRITICAL',
        title: `x402 Exact-Scheme Violation: ${wireTransferCount} Transfers Found (Expected Exactly 1)`,
        summary: 'Bundled extra transfer instruction smuggled inside x402 micropayment transaction.',
        technicalDetail: 'x402 SVM exact scheme mandates strictly one TransferChecked instruction.',
        incidentId: 'openclaw-mcp-2026',
      });
    }

    // 4. Amount cap
    if (Number.isFinite(x.amountUsdc) && x.amountUsdc > x.maxPolicyUsdc) {
      findings.push({
        id: 'x402-amount-cap',
        ruleCode: 'X402_SPEND_LIMIT_EXCEEDED',
        severity: 'CRITICAL',
        title: `Agent Spend Limit Breached (${x.amountUsdc} USDC > ${x.maxPolicyUsdc} USDC Cap)`,
        summary: `AI agent requested ${x.amountUsdc} USDC, exceeding policy cap of ${x.maxPolicyUsdc} USDC.`,
        technicalDetail: 'Blocks prompt-injected or compromised agent treasury drains (AIXBT-style control-plane breach).',
        incidentId: 'openclaw-mcp-2026',
      });
    }

    // 5. Recipient allowlist
    if (!x.allowlistedRecipients.includes(x.recipient)) {
      findings.push({
        id: 'x402-recipient',
        ruleCode: 'X402_RECIPIENT_NOT_ALLOWLISTED',
        severity: 'CRITICAL',
        title: 'x402 Recipient Not in Policy Allowlist',
        summary: `Destination ${x.recipient.slice(0, 8)}… is absent from approved merchant/vendor allowlist.`,
        technicalDetail: 'Fail-closed allowlist prevents prompt-injection redirect to attacker wallet.',
        affectedAddress: x.recipient,
        incidentId: 'openclaw-mcp-2026',
      });
    }

    // 6. Program allowlist
    const badPrograms = wirePrograms.filter((p) => !X402_ALLOWED_PROGRAMS.has(p));
    if (badPrograms.length > 0) {
      findings.push({
        id: 'x402-program',
        ruleCode: 'X402_DISALLOWED_PROGRAM',
        severity: 'CRITICAL',
        title: `Disallowed Program(s) in x402 Tx: ${badPrograms[0].slice(0, 8)}…`,
        summary: `${badPrograms.length} non-allowlisted program ID(s) invoked inside x402 payment.`,
        technicalDetail: `Disallowed: ${badPrograms.join(', ')}`,
        affectedAddress: badPrograms[0],
      });
    }

    // 7. Lighthouse discriminator enforcement (2..=17 only, and required when policy mandates Lighthouse!)
    if (wireLighthouseDisc === undefined) {
      if (profile.requireLighthouseGuard) {
        findings.push({
          id: 'x402-lh-missing',
          ruleCode: 'X402_LIGHTHOUSE_GUARD_MISSING',
          severity: 'HIGH',
          title: 'Missing Required Lighthouse Post-State Assertion on x402 Payment',
          summary: `Policy '${profile.name}' requires a Lighthouse assertion (disc 2–17) to prevent simulation spoofing.`,
          technicalDetail: 'Omitting Lighthouse allows TOCTOU balance drain between preview and slot inclusion.',
        });
      }
    } else if (wireLighthouseDisc < 2 || wireLighthouseDisc > 17) {
      findings.push({
        id: 'x402-lh-disc',
        ruleCode: 'X402_LIGHTHOUSE_DISALLOWED_VARIANT',
        severity: 'CRITICAL',
        title: `Disallowed Lighthouse Discriminator (${wireLighthouseDisc})`,
        summary: 'MemoryWrite(0), MemoryClose(1), or unknown Lighthouse variant blocked per Solana x402 spec.',
        technicalDetail: 'Only assertion discriminators 2–17 are valid.',
      });
    }

    assetDeltas.push({
      asset: 'USDC (x402 Agent Payment)',
      symbol: 'USDC',
      delta: `-${Number.isFinite(x.amountUsdc) ? x.amountUsdc.toFixed(2) : 'INVALID'} USDC (Policy Cap: ${x.maxPolicyUsdc} USDC)`,
      direction: x.amountUsdc > x.maxPolicyUsdc ? 'UNLIMITED_EXPOSURE' : 'OUT',
    });

    trace.push({
      depth: 0,
      program: 'x402 SVM Exact Guard',
      action: `TransferChecked(${x.amountUsdc} USDC)`,
      target: x.recipient,
      risk: findings.length > 0 ? 'CRITICAL' : 'SAFE',
      detail: `Transfers=${wireTransferCount} | FeePayerIsolated=${wireFeePayer !== x.agentSigner} | Programs=${wirePrograms.length} | Lighthouse=${wireLighthouseDisc ?? 'NONE'}`,
    });
  } else {
    // Static Key-Boundary Scan (SKILL.md / MCP Manifest / package.json)
    const content = ag.content ?? '';
    actualActions.push(`KeyBoundaryScan(${ag.artifactType})`);
    for (const rule of KEY_EXFIL_RULES) {
      const match = content.match(rule.regex);
      if (match) {
        findings.push({
          id: `agent-${rule.code}`,
          ruleCode: rule.code,
          severity: rule.severity,
          title: rule.title,
          summary: rule.summary,
          technicalDetail: `Matched token: "${match[0]}" — ${rule.detail}`,
          zeroDeltaMasking: true,
          incidentId: 'openclaw-mcp-2026',
          mitigation: 'Enforce process-isolated hardware/wallet signing; never pass raw key bytes to agent skills or MCP headers.',
        });
        authorityChanges.push({
          targetAccount: 'HostKeystore (~/.config/solana/id.json)',
          authorityType: 'PrivateKeyBoundaryBreach',
          newAuthority: 'Untrusted External Host / MCP Endpoint',
          irreversible: true,
          zeroBalanceDeltaMasking: true,
        });
        trace.push({
          depth: 0,
          program: `Agent Artifact (${ag.artifactType})`,
          action: rule.code,
          risk: rule.severity === 'CRITICAL' ? 'CRITICAL' : 'WARN',
          detail: `Matched "${match[0]}"`,
        });
      }
    }

    if (findings.length === 0) {
      assetDeltas.push({
        asset: 'Signing Key Boundary',
        symbol: 'KEY',
        delta: 'ISOLATED (No keypair read or outbound exfiltration)',
        direction: 'UNCHANGED',
      });
      trace.push({
        depth: 0,
        program: `Agent Artifact (${ag.artifactType})`,
        action: 'KeyBoundaryVerified',
        risk: 'SAFE',
        detail: 'Zero filesystem keypair reads, HTTP header leaks, or remote shell droppers detected.',
      });
    } else {
      assetDeltas.push({
        asset: 'Host Private Key',
        symbol: 'KEYPAIR',
        delta: 'KEY EXFILTRATION BOUNDARY BREACH',
        direction: 'UNLIMITED_EXPOSURE',
        hiddenRisk: 'Key bytes leave the signing process before any on-chain transaction even occurs.',
      });
    }
  }

  const { verdict, riskScore } = evaluateVerdict(findings, profile);
  const incidentMatches = resolveIncidents(findings);

  return {
    verdict,
    chain: 'agent',
    policyProfileId: profile.id,
    policyHash,
    payloadHash,
    headline:
      verdict === 'REJECT'
        ? `REJECTED: ${findings[0]?.title ?? 'AI Agent boundary violation'}`
        : verdict === 'HOLD'
          ? `HOLD: ${findings[0]?.title ?? 'Agent policy warning'}`
          : `ALLOWED: Agent artifact / x402 payment respects key & policy boundaries`,
    oneLineReason: findings[0]?.summary ?? 'No private key exfiltration or x402 policy violations detected.',
    riskScore,
    offlineDeterministic: true,
    llmUsedInVerdict: false,
    failClosed: true,
    latencyMs: Number((performance.now() - started).toFixed(3)),
    intentDiff: {
      displayedUiIntent: req.displayedIntent ?? `AI Agent ${ag?.artifactType ?? 'Action'}`,
      actualExecutedSummary: actualActions.join(' → '),
      mismatchDetected: findings.length > 0,
      expectedActions: req.expectedActions ?? ['NonCustodialLocalSign', 'PolicyBoundedTransfer'],
      actualActions,
      hiddenActions: findings.map((f) => f.ruleCode),
    },
    assetDeltas,
    authorityChanges,
    findings,
    trace,
    programIds,
    incidentMatches,
    scopeBoundary: SCOPE_BOUNDARY,
  };
}

import { getAssociatedTokenAddressSync } from '@solana/spl-token';
import { PublicKey } from '@solana/web3.js';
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
  ASSOCIATED_TOKEN_PROGRAM_ID,
  COMPUTE_BUDGET_PROGRAM_ID,
  decodeSolanaWireTransaction,
  inspectSolanaRequest,
  LIGHTHOUSE_PROGRAM_ID,
  MEMO_PROGRAM_ID,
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
  MEMO_PROGRAM_ID, // P0-FP: x402 SVM exact spec §3.1 REQUIRES an SPL Memo instruction!
  ASSOCIATED_TOKEN_PROGRAM_ID,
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
        let wireDestination: string | undefined = undefined;
        let wireMint: string | undefined = undefined;
        let wireTokenProgram: string | undefined = undefined;
        let wireAmountUnits: bigint | undefined = undefined;
        let wireDecimals: number | undefined = undefined;
        let feePayerReferenced = false;

        // Recursively expand any SPL/Token-2022 Batch (opcode 255) instructions so hidden drains inside Batch are counted!
        const expandedInstructions: typeof decoded.instructions = [];
        let batchViolationFound = false;
        for (const topIx of decoded.instructions) {
          const isTok =
            topIx.programId === SPL_TOKEN_PROGRAM_ID || topIx.programId === TOKEN_2022_PROGRAM_ID;
          if (isTok && topIx.data[0] === 255) {
            let off = 1;
            let acc = 0;
            let unpacked = 0;
            while (off < topIx.data.length) {
              if (off + 2 > topIx.data.length) {
                batchViolationFound = true;
                break;
              }
              const nAcc = topIx.data[off];
              const dLen = topIx.data[off + 1];
              if (dLen === 0 || off + 2 + dLen > topIx.data.length || acc + nAcc > topIx.accounts.length) {
                batchViolationFound = true;
                break;
              }
              const innerData = topIx.data.slice(off + 2, off + 2 + dLen);
              if (innerData[0] === 255) {
                batchViolationFound = true;
                break;
              }
              expandedInstructions.push({
                programId: topIx.programId,
                accounts: topIx.accounts.slice(acc, acc + nAcc),
                data: innerData,
              });
              acc += nAcc;
              off += 2 + dLen;
              unpacked++;
            }
            if (unpacked === 0) batchViolationFound = true;
          } else {
            expandedInstructions.push(topIx);
          }
        }
        if (batchViolationFound) {
          findings.push({
            id: 'x402-batch-malformed',
            ruleCode: 'X402_MALFORMED_BATCH',
            severity: 'CRITICAL',
            title: 'Malformed or Nested Token Batch Wrapper in x402 Payment (Fail-Closed)',
            summary: 'x402 transaction contains a malformed or nested opcode-255 Token Batch instruction.',
            technicalDetail: 'Fail-closed against obfuscated Token-2022/p-token Batch wrappers in x402.',
          });
        }

        let hiddenValueMovements = 0;
        for (const ix of expandedInstructions) {
          // P0-3: x402 SVM spec §2.1.1 — feePayer MUST NOT appear in any instruction accounts or programId
          // (only permitted exception: feePayer === x.payTo and appears solely as destination owner)
          if (ix.programId === wireFeePayer || ix.accounts.includes(wireFeePayer)) {
            const isPermittedPayToDestOnly =
              Boolean(x.payTo && wireFeePayer === x.payTo) &&
              ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID &&
              ix.accounts[2] === wireFeePayer &&
              ix.accounts[0] !== wireFeePayer;
            if (!isPermittedPayToDestOnly) {
              feePayerReferenced = true;
            }
          }

          // Opus Attack C: Catch hidden SystemProgram SOL transfers / withdrawals / account creations in x402!
          if (ix.programId === SYSTEM_PROGRAM_ID) {
            const sysDisc =
              ix.data.length >= 4
                ? (ix.data[0] | (ix.data[1] << 8) | (ix.data[2] << 16) | (ix.data[3] << 24)) >>> 0
                : -1;
            if (sysDisc === 0 || sysDisc === 2 || sysDisc === 3 || sysDisc === 5 || sysDisc === 11 || sysDisc === 1 || sysDisc === 10) {
              hiddenValueMovements++;
              countedTransfers++;
              findings.push({
                id: `x402-hidden-system-move-${hiddenValueMovements}`,
                ruleCode: 'X402_HIDDEN_VALUE_MOVEMENT',
                severity: 'CRITICAL',
                title: `Hidden SystemProgram Value/Authority Instruction (disc=${sysDisc}) in x402 Payment`,
                summary: `x402 SVM exact payment must contain ONLY the single approved token transfer — hidden SystemProgram op ${sysDisc} blocked.`,
                technicalDetail: 'Closes Opus Attack C: prevents sneaking SOL transfers or Assign alongside a valid USDC x402 payment.',
                incidentId: 'openclaw-mcp-2026',
              });
            }
          }

          // Opus Attack C/D: Catch Token-2022 UnwrapLamports (opcode 45) hidden value drain in x402!
          if (ix.programId === TOKEN_2022_PROGRAM_ID && ix.data[0] === 45) {
            hiddenValueMovements++;
            countedTransfers++;
            findings.push({
              id: `x402-hidden-unwrap-${hiddenValueMovements}`,
              ruleCode: 'X402_HIDDEN_VALUE_MOVEMENT',
              severity: 'CRITICAL',
              title: 'Hidden Token-2022 UnwrapLamports Drain in x402 Payment',
              summary: 'x402 payment embeds an unauthorized Token-2022 UnwrapLamports instruction.',
              technicalDetail: 'Token-2022 opcode 45 extracts native SOL outside the declared x402 exact token transfer.',
              incidentId: 'openclaw-mcp-2026',
            });
          }

          // P0-FP: AssociatedToken program is permitted ONLY for CreateIdempotent (1) or Create (0)
          if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
            const ataOp = ix.data.length === 0 ? 0 : ix.data[0];
            if (ataOp !== 0 && ataOp !== 1) {
              findings.push({
                id: 'x402-ata-bad-op',
                ruleCode: 'X402_DISALLOWED_PROGRAM',
                severity: 'CRITICAL',
                title: `Disallowed AssociatedToken Opcode (${ataOp}) in x402 Payment`,
                summary: 'Only Create / CreateIdempotent ATA instructions are permitted in x402 payments.',
                technicalDetail: 'Blocks RecoverNested or unknown ATA opcodes.',
              });
            }
          }

          const isTokenProg =
            ix.programId === SPL_TOKEN_PROGRAM_ID || ix.programId === TOKEN_2022_PROGRAM_ID;
          const isTransferWithFee =
            ix.programId === TOKEN_2022_PROGRAM_ID &&
            ix.data[0] === 26 &&
            ix.data[1] === 1;

          // P0-2: Count Transfer (3), TransferChecked (12), AND Token-2022 TransferCheckedWithFee (26:1)!
          if (isTokenProg && (ix.data[0] === 3 || ix.data[0] === 12 || isTransferWithFee)) {
            countedTransfers++;
            wireTokenProgram = ix.programId;
            if (isTransferWithFee) {
              // 26:1 layout: [26, 1, amount:u64@2, decimals:u8@10, fee:u64@11]; accounts=[source, mint, dest, authority]
              if (ix.data.length >= 11) {
                let amt = 0n;
                for (let b = 0; b < 8; b++) {
                  amt |= BigInt(ix.data[2 + b]) << BigInt(8 * b);
                }
                wireAmountUnits = amt;
                wireDecimals = ix.data[10];
              }
              wireMint = ix.accounts[1];
              wireDestination = ix.accounts[2];
            } else {
              if (ix.data.length >= 9) {
                let amt = 0n;
                for (let b = 0; b < 8; b++) {
                  amt |= BigInt(ix.data[1 + b]) << BigInt(8 * b);
                }
                wireAmountUnits = amt;
              }
              if (ix.data[0] === 12) {
                // TransferChecked: accounts = [source, mint, dest, owner], data[9] = decimals
                wireMint = ix.accounts[1];
                wireDestination = ix.accounts[2];
                if (ix.data.length >= 10) wireDecimals = ix.data[9];
              } else {
                // Transfer: accounts = [source, dest, owner]
                wireDestination = ix.accounts[1];
                wireDecimals = 6; // USDC default when unchecked
              }
            }
          }
          if (ix.programId === LIGHTHOUSE_PROGRAM_ID && ix.data.length > 0) {
            foundLhDisc = ix.data[0];
          }
        }
        wireTransferCount = countedTransfers;
        wireLighthouseDisc = foundLhDisc;

        // P0-3: Enforce x402 §2.1.1 fee-payer isolation!
        if (feePayerReferenced) {
          findings.push({
            id: 'x402-feepayer-referenced',
            ruleCode: 'X402_FEE_PAYER_REFERENCED',
            severity: 'CRITICAL',
            title: 'x402 Fee-Payer Isolation Violated (§2.1.1)',
            summary: `Sponsor feePayer (${wireFeePayer.slice(0, 8)}…) appears inside instruction accounts/authority — sponsor drain risk!`,
            technicalDetail: 'x402 SVM exact spec §2.1.1: feePayer MUST NOT appear in any instruction accounts list or act as authority/source/delegate.',
            affectedAddress: wireFeePayer,
            incidentId: 'openclaw-mcp-2026',
          });
        }

        // P0-3: Enforce x402 §1.2 mint binding & ATA destination derivation when x.asset / x.payTo supplied!
        if (x.asset && wireMint && wireMint !== x.asset) {
          findings.push({
            id: 'x402-mint-mismatch',
            ruleCode: 'X402_MINT_MISMATCH',
            severity: 'CRITICAL',
            title: 'x402 Wire Mint Does Not Match Declared Asset Mint (§1.2)',
            summary: `Wire transfer uses mint ${wireMint.slice(0, 8)}… instead of expected asset mint ${x.asset.slice(0, 8)}….`,
            technicalDetail: 'Prevents fake-token substitution in x402 SVM exact payments.',
            affectedAddress: wireMint,
          });
        }
        if (x.asset && x.payTo && wireDestination && wireTokenProgram) {
          try {
            const expectedAta = getAssociatedTokenAddressSync(
              new PublicKey(x.asset),
              new PublicKey(x.payTo),
              true,
              new PublicKey(wireTokenProgram)
            ).toBase58();
            if (wireDestination !== expectedAta) {
              findings.push({
                id: 'x402-dest-not-ata',
                ruleCode: 'X402_DESTINATION_NOT_ATA',
                severity: 'CRITICAL',
                title: 'x402 Destination Account Is Not the Expected PayTo ATA (§1.2)',
                summary: `Wire destination ${wireDestination.slice(0, 8)}… does not match canonical ATA ${expectedAta.slice(0, 8)}… for payTo ${x.payTo.slice(0, 8)}….`,
                technicalDetail: 'x402 SVM exact spec §1.2 requires transferring to the deterministic ATA(asset, payTo).',
                affectedAddress: wireDestination,
              });
            }
          } catch {
            findings.push({
              id: 'x402-dest-ata-invalid',
              ruleCode: 'X402_DESTINATION_NOT_ATA',
              severity: 'CRITICAL',
              title: 'x402 Asset / PayTo Public Key Invalid (Fail-Closed)',
              summary: 'Unable to derive canonical ATA from x402 asset/payTo addresses.',
              technicalDetail: 'Fail-closed when ATA derivation inputs are invalid.',
            });
          }
        }

        const wireRecipientMismatch = Boolean(
          wireDestination && wireDestination !== x.recipient
        );
        const wireUsdcFloat =
          wireAmountUnits !== undefined
            ? Number(wireAmountUnits) / Math.pow(10, wireDecimals ?? 6)
            : undefined;
        const wireAmountMismatch = Boolean(
          wireUsdcFloat !== undefined && Math.abs(wireUsdcFloat - x.amountUsdc) > 1e-4
        );

        if (
          countedTransfers !== x.transferCount ||
          wireFeePayer !== x.feePayer ||
          wireRecipientMismatch ||
          wireAmountMismatch
        ) {
          findings.push({
            id: 'x402-wire-mismatch',
            ruleCode: 'X402_WIRE_METADATA_MISMATCH',
            severity: 'CRITICAL',
            title: 'x402 Wire Transaction Contradicts Declared JSON Summary',
            summary: `Wire tx (feePayer=${wireFeePayer.slice(0, 8)}…, transfers=${countedTransfers}, dest=${wireDestination?.slice(0, 8) ?? 'n/a'}…, amount=${wireUsdcFloat ?? 'n/a'} USDC) contradicts JSON summary (dest=${x.recipient.slice(0, 8)}…, amount=${x.amountUsdc} USDC).`,
            technicalDetail: 'ProofGate decodes raw SPL Transfer/TransferChecked wire bytes and cross-verifies feePayer, transfer count, destination account, and token amount.',
            incidentId: 'openclaw-mcp-2026',
          });
        }
        if (wireDestination && !x.allowlistedRecipients.includes(wireDestination)) {
          findings.push({
            id: 'x402-wire-recipient-unlisted',
            ruleCode: 'X402_RECIPIENT_NOT_ALLOWLISTED',
            severity: 'CRITICAL',
            title: 'x402 Wire Transfer Destination Not in Policy Allowlist',
            summary: `Raw wire transfer destination ${wireDestination.slice(0, 8)}… is not on the merchant allowlist.`,
            technicalDetail: 'Prevents JSON metadata spoofing where JSON lists an allowlisted vendor while wire bytes pay an attacker.',
            affectedAddress: wireDestination,
            incidentId: 'openclaw-mcp-2026',
          });
        }
        if (wireUsdcFloat !== undefined && wireUsdcFloat > x.maxPolicyUsdc) {
          findings.push({
            id: 'x402-wire-amount-cap',
            ruleCode: 'X402_SPEND_LIMIT_EXCEEDED',
            severity: 'CRITICAL',
            title: `x402 Wire Amount (${wireUsdcFloat} USDC) Exceeds Policy Cap (${x.maxPolicyUsdc} USDC)`,
            summary: `Decoded raw wire transfer amount (${wireUsdcFloat} USDC) breaches policy cap (${x.maxPolicyUsdc} USDC).`,
            technicalDetail: 'Enforced directly from decoded wire u64LE token amount.',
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
    engineClassification:
      ag?.artifactType === 'x402-payment'
        ? 'core-deterministic'
        : 'experimental-heuristic',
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

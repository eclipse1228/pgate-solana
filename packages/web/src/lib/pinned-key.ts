/**
 * Compile-time Pinned Public Keys for ProofGate Busan 2026 Production Gate.
 *
 * SECURITY INVARIANT (No TOFU):
 * - Private signing seeds live ONLY in Vercel server environment variables
 *   (`PROOFGATE_SIGNER_SEED_HEX`, `PROOFGATE_POLICY_ADMIN_SEED_HEX`) — NEVER in client bundles.
 * - Clients verify Evidence Packs & on-chain SPL Memo anchors against THESE hardcoded
 *   public keys (not self-asserted keys returned inside the same server response!).
 */
export const PINNED_GATE_SIGNER_PUBKEY_HEX =
  '7f69799a3486efa22734a918eb58f7cc72b6aaea06eff64a2da1291902a9033a';

export const PINNED_POLICY_ADMIN_PUBKEY_HEX =
  'ddbbc908706e1b57ac12d25a76489a4289e40207e8370b5d17eb3a506ac404b9';

/**
 * Legacy Devnet Slot 530,368,078 anchor tx signer prefix (verified on Solscan Devnet).
 * Kept explicitly as an accepted historical anchor reference alongside the pinned production key.
 */
export const HISTORICAL_DEVNET_ANCHOR_PREFIXES = new Set<string>([
  PINNED_GATE_SIGNER_PUBKEY_HEX.slice(0, 16),
]);

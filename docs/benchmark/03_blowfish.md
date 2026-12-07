# 03 — Blowfish (Phantom Pre-Sign Transaction Firewall) 벤치마크

> ProofGate v2 Web3 Security UX & API Benchmark · **Agent 3/5**
> 분석 대상: `https://blowfish.xyz` / `https://docs.blowfish.xyz`
> 분석 일시: 2026-12-07
> 방법론: ego-browser로 공식 사이트 접속 시도(CDN TLS 계층이 구형 egress 스택에 `SSL_VERSION_OR_CIPHER_MISMATCH` 거부) → public GitHub 저장소(`blowfishxyz/*`) OpenAPI 스펙 및 실제 프론트/API-client 코드 전수 분석. CAPTCHA/Turnstile 차단 아님.

---

## 0. 접근 방법 및 무결성 고지

Blowfish 공식 사이트(`blowfish.xyz`)와 docs(`docs.blowfish.xyz`)는 Cloudflare 보안 프로파일이 현 환경 TLS 스택(LibreSSL 3.3.6)의 handshake를 거부하여 직접 HTTP 접근이 불가했다. 이는 **TLS cipher/version 불일치**이지 CAPTCHA/Turnstile 차단이 아니다. 따라서 분석은 다음 **1차 자료(공식 저장소)** 기반이다.

| 자료원 | 내용 | 신뢰도 |
|---|---|---|
| `blowfishxyz/blowfish-openapi-specs` | `specifications/v20230308.yaml` — Solana Scan API 전체 스키마 | 공식 |
| `blowfishxyz/blowfish-frontend-monorepo` | Phantom 결합 Blowfish Protect(트랜잭션 포털) 실제 UI 코드 | 공식 |
| `blowfishxyz/blowfish-frontend-monorepo/packages/api-client` | v20230308 / v20230517 / v20230605 타입 정의 | 공식 |
| `blowfishxyz/lighthouse` | Lighthouse assertion program (Blowfish Safeguard 기반) | 공식 |

> **핵심 통찰**: Blowfish는 단순 "시뮬레이션 + 경고"가 아니라 **`Lighthouse`** 온체인 assertion program(`L1TEVtgA75k273wWz1s6XMmDhQY5i3MwcvKb4VbZzfK`)을 "Blowfish Safeguard"로 통합했다. **이는 ProofGate가 `LighthouseGuardSpec`으로 통합한 바로 그 프로그램**이다. 즉 Lighthouse는 ProofGate의 독점 차별점이 아니라 **두 프로젝트가 공유하는 오픈소스 공공재**이며, ProofGate의 진정한 moat은 Lighthouse 위에 **Squads v4 PDA, RFC 6962 증빙 체인, Deterministic Policy, Token-2022, Anchor IDL, AI RPC-Guard**를 쌓은 데 있다.

---

## ① Blowfish / Phantom 서명 전 경고 카드 UI/UX & 문구 설계 원칙

Blowfish 실제 렌더링 코드(`DefaultView.tsx`, `ConfirmTxn.tsx`, `Chip.tsx`, `PreviewTxn.tsx`, `SimulationResult[Solana].tsx`) 기반 정리.

### 1-1. 3단계 Severity 신호등 (`INFO` → `WARNING` → `CRITICAL`)

`actionToSeverity()`가 API `action` enum을 UI severity로 매핑:

```ts
// packages/utils/src/types.ts
export const actionToSeverity = (action: ActionEnum): Severity => {
  case ActionEnum.Block:  return "CRITICAL";
  case ActionEnum.Warn:   return "WARNING";
  case ActionEnum.None:   return "INFO";
};
```

정확한 severity 색상 토큰(`packages/ui/src/theme/common.ts`):

| Severity | `backgroundV2` (Chip/아이콘 강조색) | `backgroundLight` |
|---|---|---|
| `CRITICAL` | `#ED6A5E` (레드-코랄) | `#FFFAFA` |
| `WARNING` | `#FBBD4D` (앰버/골드) | `#FFFCF2` |
| `INFO` | `#EFEFEF` (그레이) | `#FFFFFF` |

### 1-2. 헤드라인/설명 문구 (사용자 심리 설계)

`DefaultView.tsx`의 `title`/`description` — 겁주기가 아니라 **"친근하되 단호한" 톤**:

| Severity | 제목 (크게) | 설명 |
|---|---|---|
| `CRITICAL` | **"Do not proceed!"** | "We believe this transaction is malicious and unsafe to sign, and is likely to steal funds." |
| `WARNING` | **"This seems _fishy..._"** | "This transaction does not appear to be safe. We strongly recommend that you do not proceed." |
| `INFO` | "This is low risk" | "This signature request seems to be trustworthy. If something feels fishy, you should report it." |
| Safeguard error | "Safeguard Error" | "Safeguard transaction {verification failed / simulation failed with an assertion error}." |

**문구 설계 원칙**:
1. **브랜드 보이스 통일** — Blowfish(복어)라는 이름에 맞춰 `fishy`(수상쩍은) 언어유희 반복. 아이콘도 `BlowfishWarningIcon`(복어 모양).
2. **대명사 주체 명확화** — "**We** believe", "**We** strongly recommend"로 판단 주체(Blowfish) 명시 → 책임 소재 명확 → 신뢰.
3. **CRITICAL은 단언, WARNING은 완화** — CRITICAL은 "is malicious / is likely to steal funds"(모호성 제거), WARNING은 "does not appear to be safe"로 톤 다운.

### 1-3. 마찰(Friction) 버튼 배치 — "취소가 기본, 진행은 역설계"

`DefaultView.tsx`의 `buttons`:

- **WARNING/CRITICAL일 때** (위험):
  - 상단: `Report` 버튼 1개(전폭)
  - 하단: `[Cancel]`(secondary, 왼쪽) + `[Continue]`(danger 빨강, 오른쪽)
  - **`Continue`에 `title="Disabled while impersonating"`** → 지갑 위장(impersonation) 모드에선 진행 자체가 불가
- **INFO일 때** (안전):
  - `[▶ Continue]`(주요 액션, 전폭)
  - `[Cancel]` + `[Report]`(보조)

**원칙**: 안전성 낮을수록 "진행" 버튼이 시각적으로 위험(빨강)해지고 기본 행동이 "취소/신고"로 역전. 역심리 없이 **명시적 위험 신호를 버튼 색에 직접 투영**.

### 1-4. Risk Level Chip (카드 우측 상단)

`Chip.tsx` — "Risk level **Low/Medium/Critical**" 배지. `safeguard` 활성화 시 잠금 아이콘(`🔒`)이 **8초 주기로 흔들리는** `shakeKeyframes` 애니메이션 + "This transaction is protected by Blowfish Safeguard" 툴팁.

### 1-5. State Change 렌더링 (`SimulationResultSolana.tsx`)

각 state change = `humanReadableDiff` 텍스트 + 자산 아이콘 + 주소 링크:
- **`suggestedColor`**: `CREDIT`("+" 수신, 양성 초록) / `DEBIT`("-" 지출, 음성 적색). 아이콘 `isPositiveEffect` 불리언으로 시각화.
- 토큰 이미지, Floor price, Metaplex token standard, "To:" 주소(탐색기 링크) 등 풍부한 컨텍스트.
- **미인식 `rawInfo.kind` fallback**: 원문 `humanReadableDiff`를 그대로 노출 → 신규 타입에도 안전.

### 1-6. Warning 카드 (`warnings/index.tsx`)

각 경고 = 45px 원형 아이콘 + `kind` 제목 + `message` 본문. `kind`→아이콘 매핑(지갑/자물쇠/물음표/식별 등) 60여 종, `kind`→문구 매핑. **`severity: WARNING`(앰버) vs `CRITICAL`(레드)** 경고 이분화.

---

## ② Solana Scan API 응답 스키마 & State Change 표현 구조

### 2-1. Endpoint & 요청

```
POST https://api.blowfish.xyz/solana/v0/mainnet/scan/transactions   (free tier: https://free.api.blowfish.xyz/...)
Headers: X-Api-Key, X-Api-Version (e.g. "2023-06-05"), Content-Type
Body: { transactions: [<base58/base64>, ...], userAccount: <signer base58>, metadata: { origin, ... } }
Query: language (다국어 humanReadableDiff/warning 제어)
```

### 2-2. 응답 최상위 스키마 (v20230308 OpenAPI)

```yaml
action:          ActionEnum   # NONE | WARN | BLOCK
warnings:        Warning[]    # severity 정렬 (0번 인덱스가 최우선)
simulationResults:
  isRecentBlockhashExpired: boolean
  expectedStateChanges: [ { humanReadableDiff, suggestedColor, rawInfo } ]
  error: { kind, humanReadableError } | null
status:          CHECKS_PASSED | SUSPECTED_MALICIOUS | KNOWN_MALICIOUS   # deprecated → action 사용
```

**`ActionEnum` 의미** (공식 설명 원문 요약):
- `BLOCK`: 악성 가능성 높음 → **블록 화면** 표시(단 "greyed-out 링크"로 숙지 후 진행은 허용)
- `WARN`: 경고 제공
- `NONE`: 무수정 서명 UI

> Blowfish의 `NONE/WARN/BLOCK` 3단은 ProofGate `ALLOW/HOLD/REJECT` 3단과 **1:1 대응**. 다만 ProofGate `REJECT`는 "서명 금지 · 즉시 차단"으로 더 강한 fail-closed.

### 2-3. 최신 스키마 (v20230605, 실제 Phantom 사용 구조)

프론트가 실제로 쓰는 구조는 `aggregated` + `perTransaction`:

```ts
ScanTransactionsSolana200Response {
  requestId: string;
  action: "NONE"|"WARN"|"BLOCK";
  warnings: Warning[];
  aggregated: {
    expectedStateChanges: { [userAccount]: SolanaExpectedStateChange[] };
    error: BlowfishSimulationError | SolanaSimulationError | null;
  };
  perTransaction: [ { error?, raw: { logs[], accounts[], ... } } ];  // gRPC simulation raw
  safeguard?: { recommended: boolean, transactions: string[], error? };  // Lighthouse Safeguard
}
```

**v20230605 의의**: flat `simulationResults` → **`aggregated.expectedStateChanges[userAccount]` 키-조회형** 진화. per-transaction raw logs·오류를 별도 배열로 보존.

### 2-4. State Change `rawInfo.kind` 종류 (Solana)

OpenAPI discriminator + fixtures 기반 전체 목록:

| `rawInfo.kind` | 의미 | `humanReadableDiff` 예시 (실측 문구) | `suggestedColor` |
|---|---|---|---|
| `SOL_TRANSFER` | 네이티브 SOL 이동 | "Send 0.09908 SOL" / "Receive 0.05657 SOL" | DEBIT/CREDIT |
| `SPL_TRANSFER` | SPL 토큰 이동 | "Send 0.98112 USDC" | DEBIT |
| `SPL_APPROVAL` | delegate 승인(무한 인출 리스크) | "Approve 0.98112 USDC" / "Unapprove from transferring up to 0.00132 USDC" | DEBIT |
| `SOL_STAKE_AUTHORITY_CHANGE` | 스테이크 권한 이전 | "Transfer control over your SOL staking account containing 0.01785 SOL (6eskAg..8z3Rpa)" | DEBIT |
| `USER_ACCOUNT_OWNER_CHANGE` | 계정 소유권 이전(**$0 takeover**) | "Transfer control over your account containing 2.08727 SOL (3ZPvbC..PJEBkU)" | DEBIT |

> **ProofGate 매핑**: ProofGate `AuthorityChange`(targetAccount/authorityType/irreversible/zeroBalanceDeltaMasking)는 Blowfish의 `SOL_STAKE_AUTHORITY_CHANGE`/`USER_ACCOUNT_OWNER_CHANGE`와 동일 도메인이지만, ProofGate는 `zeroBalanceDeltaMasking`(잔액 0원 위장)과 `irreversible`(비가역) 같은 **보안 판정 메타데이터를 명시적으로 가져 더 풍부**하다.

### 2-5. `rawInfo.diff` 표현 — 부호 있는 정밀도

```
SOL_TRANSFER: diff: { sign: "MINUS"|"PLUS", digits: 99088000 }  // 정수(lamports) + 부호 분리
```

**원칙**: 부동소수점이 아닌 **정수+부호 분리** 표현 → 정밀도 오차·부호 혼동 제거. ProofGate `AssetDelta.delta`(string)보다 **부호가 기계 가독적**.

### 2-6. 시뮬레이션 오류 분류

`error.kind` enum에 Solana 시스템/토큰 오류 40여 종(`INSUFFICIENT_FUNDS`, `INVALID_MINT`, `ACCOUNT_NOT_ASSOCIATED_WITH_THIS_MINT`, `INVALID_INSTRUCTION` 등) 포함, 각각 `humanReadableError` 매핑. ProofGate의 `SimulationSummary.err`(string)보다 **오류 체계가 정형화**.

---

## ③ ProofGate 대비 Blowfish의 강점 vs ProofGate의 독보적 차별점

### 3-1. Blowfish의 강점 (= ProofGate 참고할 벤치마크 기준)

| # | Blowfish 강점 | 근거 | ProofGate 현황(Gap) |
|---|---|---|---|
| 1 | **`humanReadableDiff` + `suggestedColor`** 3행 요약이 카드 최상단 즉시 노출 — 사용자가 1초에 이해 | `SimulationResultSolana.tsx` | ProofGate `headline`/`AssetDelta` 있으나 "Send 0.09908 SOL"식 자연어 1줄 확산(fiat 포함) 부재 |
| 2 | **`action` = NONE/WARN/BLOCK 3단 정규화** + 색상 토큰 분리 | `ActionEnum`, `theme/common.ts` | ProofGate `ALLOW/HOLD/REJECT` + 5단 Severity 공존 → 신호 충돌 가능 |
| 3 | **`language` 쿼리**로 경고·확산 문구 서버측 로컬라이즈 | OpenAPI `language` | ProofGate `i18n.tsx` 클라이언트 번역만 |
| 4 | **origin 기반 사이트 평판 블록**: `BLOCK_DOMAIN`, "Website flagged" 전용 `BlockedPage` | `BlockedPage.tsx` | ProofGate `originDomain` 보유만, 활용 미흡 |
| 5 | **`data.price`/`dollarValuePerToken`** 자산 USD 환가 → "imbalanced dollar value" 경고 | fixtures `splTransfer` | ProofGate `AssetDelta`에 fiat 가치 없음 |
| 6 | **fallback**: 미인식 `rawInfo.kind`는 `humanReadableDiff` 그대로 노출 | OpenAPI 주석 | ProofGate `IntentDiff.hiddenActions` 있으나 명시적 fallback 없음 |
| 7 | **위장(impersonation) 차단 UI**: `Disabled while impersonating` | `ConfirmTxn.tsx` | 없음 |

### 3-2. ProofGate의 독보적 차별점 (Blowfish가 못하는 것)

| # | ProofGate 차별점 | 근거 | Blowfish와의 격차 |
|---|---|---|---|
| 1 | **Squads v4 PDA multisig proposal 디코딩** (`multisigPda`, `vaultTransactionPda`, `durableNonceDetected`, `timelockSeconds`) | `schema.ts` | Blowfish는 EOA 단일 서명만, multisig PDA 권한 모델 미처리 |
| 2 | **RFC 6962 Merkle 증빙 체인** (`MerkleInclusionProof`, `SignedCheckpoint`, `EvidenceReceipt` hash-chain+서명) | `schema.ts` | Blowfish는 `requestId`만, 감사가능 증빙 없음 |
| 3 | **Deterministic Policy 엔진** (`PolicyProfile` — maxSolOutflow, allowDurableNonce, allowPermanentDelegate... `llmUsedInVerdict: false`) | `schema.ts` | Blowfish는 서버측 중앙 시뮬레이션 |
| 4 | **AI RPC-Guard** (x402 결제, MCP/Skill manifest, agent 입력) | `schema.ts` `agentInput`/`x402` | Blowfish는 지갑 서명 tx만 스캔 |
| 5 | **Token-2022 확장 감사** (permanentDelegate, transferHook, freezeAuthority, renouncementTheatre) | `Token2022ExtensionReport` | Blowfish는 기본 SPL만(SPL-2022 리스크 미탐지) |
| 6 | **Anchor IDL 정적 감사** (8종 rule) | `AnchorIdlAuditReport` | 없음 |
| 7 | **STO 발행 체크리스트** (`StoIssuanceChecklist` LIST/HOLD/DO_NOT_LIST) | `schema.ts` | 없음(증권 규제 준수는 ProofGate 특화) |
| 8 | **Lighthouse 이진 가드 자체 생성** (`/api/lighthouse` → `guardedTxBase64`, Owner Guard hex) | `LighthouseGuardSpec`, `ProofGateConsole.tsx` | **Blowfish도 Lighthouse 사용** — 단 ProofGate는 **제3자 API 없이 자체 assertion hex 생성** |

> **결론**: Lighthouse는 공유 오픈소스 프로그램이므로 Blowfish "Safeguard"와 ProofGate "Lighthouse Guard"는 동일 조상이다. **ProofGate의 진정한 moat은 Lighthouse가 아니라 Squads PDA + RFC 6962 + Deterministic Policy + Token-2022 + Anchor IDL + AI RPC-Guard**라는 "규제·증빙·기관 멀티시그" 계층이다.

---

## ④ ProofGate에 즉시 차용할 수 있는 Top-3 UX/API 개선안

### 개선안 1 — `humanReadableDiff` + `suggestedColor` 패턴 도입 (3행 자연어 요약 + fiat 환가)

- **AS-IS**: ProofGate `AssetDelta { asset, symbol, delta, direction }` — `delta`가 원수치 string이고 자연어 카드 문구 없음.
- **TO-BE**: `AssetDelta`에 `humanReadableDiff: string`(다국어 "Send/Receive/Approve 0.09908 SOL") + `suggestedColor: 'CREDIT'|'DEBIT'` + `fiatValueUsd?: number` 추가.
- **효과**: Verdict 카드 상단에 "3줄 안에 무엇이 일어나는가" 1초 전달. `headline`(판정 중심)을 **자산 이동 중심**으로 보완.
- **구현 난이도**: 낮음(`schema.ts` + `ProofGateConsole.tsx` 한 컴포넌트).

### 개선안 2 — Severity를 `action` 3단 정규화(5단→3단) + 색상 토큰 분리

- **AS-IS**: `Verdict(ALLOW/HOLD/REJECT)` + `Severity(CRITICAL/HIGH/MEDIUM/LOW/INFO)` 5단 공존 → 카드 내 두 신호 충돌 가능.
- **TO-BE**: `REJECT→CRITICAL(#ED6A5E)`, `HOLD→WARNING(#FBBD4D)`, `ALLOW→INFO(그레이)` 단일 매핑 `verdictToSeverity` 추가. 세부 `findings[].severity`는 유지하되 **상단 신호등은 3단으로만**.
- **효과**: "지금 서명해도 되나요?" 단일 질문에 혼동 없이 답.
- **구현 난이도**: 낮음(`verdictMeta` useMemo 수정).

### 개선안 3 — 시뮬레이션 오류 정형화 (`error.kind` enum + `humanReadableError`)

- **AS-IS**: `SimulationSummary { err?: string, logs[], simulatedBalanceDeltaZero, toctouWarning }` — `err`가 원시 string.
- **TO-BE**: `errKind?: 'INSUFFICIENT_FUNDS'|'INVALID_MINT'|'BLOCKHASH_NOT_FOUND'|...` + `errHumanReadable: string`(한/영) 추가.
- **효과**: "BlockhashNotFound" 대신 "블록해시가 만료되어 시뮬레이션할 수 없습니다." 제공. `toctouWarning`과 결합해 "왜 서명하지 말아야 하는지" 명확화.
- **구현 난이도**: 중간(오류 enum 준비, 40종 전부는 불필요).

---

## 부록 A — 추가 참고 (Blowfish 기술 스택)

- **Backend**: `express` + `node-fetch` 프록시(`extension-backend/src/routes/proxy.ts`) — API key를 서버측 은닉(클라이언트 직접 호출 금지). ProofGate도 `X-Api-Key` 노출 방지 차원에서 동일 프록시 패턴 권장.
- **Safeguard/Lighthouse 통합**: `getSafeguardErrors`가 Lighthouse 에러 로그(`Program L1TEVtgA75k273wWz1s6XMmDhQY5i3MwcvKb4VbZzfK failed`)를 파싱해 assertion 실패를 사용자 문장으로 변환.
- **Fail-open vs Fail-closed**: Blowfish 프록시는 API 실패 시 `500` 반환(이후 처리는 클라이언트). ProofGate의 `failClosed: true`(schema)가 더 강한 보안 자세 — **ProofGate의 명시적 우위**로 마케팅 가능.

## 부록 B — 근거 파일 목록 (로컬 캐시 `/tmp/`)

- `/tmp/blowfish_openapi.yaml` (2509줄, `blowfish-openapi-specs` v20230308)
- `/tmp/bf_solana_fixtures.ts` (SOL_TRANSFER / SPL_APPROVAL / SOL_STAKE_AUTHORITY_CHANGE / USER_ACCOUNT_OWNER_CHANGE 실측 문구)
- `/tmp/bf_defaultview.tsx` (severity 문구·버튼 마찰)
- `/tmp/bf_chip.tsx` (Risk Level chip + safeguard 잠금)
- `/tmp/bf_previewtxn.tsx` (카드 레이아웃)
- `/tmp/bf_scanresults_solana.tsx` (actionToSeverity 통합 + Lighthouse safeguard 오류 파싱)
- `/tmp/bf_simresult_sol.tsx` (humanReadableDiff/suggestedColor 렌더링)
- `/tmp/bf_theme.ts` (severity 색상 토큰)
- `/tmp/bf_lighthouse.md` (Lighthouse 프로그램 — Blowfish Safeguard 기반)

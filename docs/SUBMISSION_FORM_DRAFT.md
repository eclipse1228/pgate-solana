# 부산 블록체인 해커톤 2026 — 구글 폼 제출 초안 (`pgate-solana` / ProofGate)

## 1. 프로젝트명 (Project Name)
**ProofGate (`pgate-solana`)**

## 2. 참가 트랙 (Track)
**Track 03: 블록체인을 더 안전하게 (Secure the Chain)**
*(스마트컨트랙트 취약점 분석 / 지갑과 플랫폼 보안 / 화이트해킹 기반 솔루션 / 감사 도구)*

## 3. 한 줄 소개 (One-Line Tagline)
**솔라나 거래(Squads 멀티시그 · 자율 결제 AI 에이전트 · Token-2022)를 실행 직전에 로컬에서 강제 차단하고, 어떤 서명 정책으로 무엇을 왜 막았는지 운영자조차 변조·삭제할 수 없는 C2SP · RFC 9162 블랙박스로 봉인하는 100% MIT 비수탁 보안 방화벽.**

## 4. 프로젝트 소개 (Project Introduction)

### 명확한 문제와 2026년 솔라나 생태계 인사이트
이미 시중에는 우수한 솔라나 보안 도구들이 존재합니다(`Phantom/Blowfish`, `SignLens`, `Squads multisig-verifier/cli/monitor`, `Sudont`, `x402-spendguard`, `Anchorage VisualSign`, `Fordefi/Fireblocks`, `Hypernative`). 그러나 실제 트레저리·AI 에이전트 운영 현장에서 **2가지 결정적 공백**이 그대로 남아 있습니다:
1. **비수탁 환경의 실행 전 정책·상태 방어 공백:** `Fordefi/Fireblocks`는 키를 벤더 MPC로 이전해야 하고, 기존 오픈소스 도구는 단건 경고/차단만 수행해 **프롬프트 인젝션 봇의 소액 분할 탈취(Salami-Slicing)** 나 연쇄 공격에 대한 시간창 누적 한도(Velocity)·자동 비상 잠금(Circuit Breaker)이 없으며, `Squads multisig-verifier`는 `Drift::update_admin` 같은 커스텀 프로토콜 명령을 raw hex로 표시합니다.
2. **사고 다음 날의 무증명 블랙홀:** 기존 도구는 화면에 경고하거나 로컬에서 차단한 뒤 끝납니다. 정작 사고 다음 날, 보안팀이나 AI 운영자가 **"어젯밤 정책 한도를 몰래 풀지 않았고, 차단 기록을 지우거나 이중 장부(Split-View)를 만들지 않았다"** 는 사실을 운영자 서버 DB를 믿지 않고 제3자에게 증명할 방법이 없습니다.

### ProofGate (`pgate-solana`) 핵심 해결책 — 비수탁 `Fordefi/Fireblocks` 정책 방화벽 × `Sigstore/C2SP` 블랙박스
단 하나의 100% MIT/Apache-2.0 결정론 엔진(`@proofgate/core`, **LLM 0회**, 비수탁, Fail-Closed) 위에서 실제 동작하는 제품 흐름을 통합 구현했습니다:

1. **서버 무신뢰 C2SP · RFC 9162 감사 블랙박스 (`packages/core` + `packages/cli` + `packages/web`):**
   - **이중 키 분리:** 컴파일 타임 고정 Gate 키(`7f69799a3486efa2…`)와 별도 Policy Admin 키를 분리해 운영자의 정책 완화·기록 변조를 원천 차단.
   - **실제 RFC 9162 $O(\log N)$ Merkle Consistency Proof (`SUBPROOF`) & 8/8 변조 적발:** 운영자가 **진짜 Gate 키로 과거 `REJECT`를 `ALLOW`로 재서명한 이중 장부(`Split-View Equivocation`)** 까지 단독 서명 통과 → 일관성 증명 `CONSISTENCY_BROKEN`으로 즉시 적발.
   - **표준 C2SP `tlog-checkpoint` Signed Note & `vkey` + 단일 영수증 `.proofgate.bundle.json`:** `cosign verify` 스타일의 오프라인 CLI 1줄 검증(`npx proofgate verify-evidence ... --vkey --policy-admin --prev-checkpoint`)과 실제 Solana Devnet Slot `530,472,976` SPL Memo 앵커 고정키 검증.
   - **Anchorage VisualSign 영감 Verifiable WYSIWYS & Blockaid 3축 노출:** 결정론 `ClearSignManifest`(`Condensed/Expanded` + `manifestHash`)를 영수증 서명에 직접 바인딩하고, 모든 거래를 **잔액 변동 / 권한 변경 / 위임 노출** 3축으로 분리해 `"$0 잔액 변화 · 권한 탈취 함정"`을 즉시 노출.
2. **코드 0줄 `LiteSVM v1.6.3` 메인넷 포크 AI 에이전트 로컬 RPC 방화벽 (`proofgate rpc-guard`, `53/53 PASS`):**
   - `SOLANA_RPC_URL=http://127.0.0.1:8999` 1줄 교체로 장착.
   - **Fordefi/Fireblocks형 롤링 시간창 Velocity 예산**(`$250` 단건 한도 아래 `$180 × 6회` 분할 탈취 시 `-32002` 차단, `simulateTransaction` dry-run 비차감, `--state-file` 재시작 유지) + **Hypernative형 자동 Circuit Breaker**(3연속 `REJECT` 시 `-32003` 비상 잠금 + 머클 기록) + **선언형 Policy-as-Code**(`--policy custom.json`, `allowedPrograms/deniedPrograms`, `proofgate policy-diff`) + **SIEM NDJSON**(`GET /evidence?format=ndjson`).
3. **Chrome Extension (MV3) 로컬 Hard-Deny 서명 차단기 (`packages/extension`, 실제 Chrome 158 `65/65 PASS`):**
   - 원격 서버 전송 0(로컬 오프라인 + 선택적 로컬 `127.0.0.1:8999` LiteSVM 전용). `window.solana` + **Wallet Standard**의 `signTransaction`/`signAllTransactions`/`signMessage`/`signIn`(SIWS)을 팝업 직전에 가로채며, 기관·AI 프로필(`hardDenyCritical`)에서는 `CRITICAL REJECT` 시 강제 진행 버튼 자체를 제거하고 백그라운드에서 강제 차단합니다.
4. **Squads v4 워치독 · 지갑 위임(Delegate) 원클릭 Revoke · Token-2022 권한 체크리스트 (`packages/web` + `packages/cli`):**
   - AGPL 없는 MIT 순수 Borsh 디코더로 메인넷 `$285M` Drift PDA(`2QmMUB…DDAwc`)를 해독하고 **거버넌스 자세(`time_lock=0s`) vs 페이로드 공격(`Drift::update_admin`)** 을 분리. 웹훅 테스트·Vercel Private Blob 일일 스냅샷 및 1초 실시간 WebSocket CLI 데몬 제공.
   - SPL + Token-2022 지갑 위임 전수 조회(RPC 실패 시 `SOL_WALLET_SCAN_RPC_INCOMPLETE` Fail-Closed `HOLD`) 및 공식 `opcode 5` 비수탁 원클릭 Revoke TX 빌더.
   - Token-2022 권한·확장 체크리스트(메인넷 Paxos PYUSD `HOLD` vs Devnet 위장 포기 민트 `8V5X…NuiJ` `DO_NOT_LIST`) + 9규칙 Anchor IDL 감사.

### 실증 및 재현 검증 기록
- **라이브 프로덕션 풀스택 E2E (`https://proofgate-busan.vercel.app`):** **35 / 35 PASSED (100%)** (`docs/JUDGE_E2E_VERIFICATION_LOG.md`)
- **실제 Chrome 158 MV3 확장 + Hard-Deny E2E:** **65 / 65 PASSED**
- **LiteSVM v1.6.3 + Velocity + Circuit Breaker + Policy-as-Code E2E:** **53 / 53 PASSED**
- **Core 단위·암호학 테스트 (RFC 9162 136쌍 · Split-View · C2SP · Bundle · 가격 오라클 `$0` 주입 회귀 포함):** **20 / 20 PASSED**
- **저자 자체 제작 적대적 홀드아웃(데모 9개 프리셋과 비중복):** **53 / 53 (100% TPR · 0% FPR · 0 LLM)**

### 명시적 범위 및 정직한 한계 공개
- 비수탁 실행 전 방화벽이므로 악성 공동서명자 공모, 서명 PC 장악·개인키 탈취(HSM/MPC 영역)는 대체하지 못합니다.
- Token-2022 `PermanentDelegate`는 민트 레벨 권한이라 보유자 회수(`opcode 5`)가 불가능해 경고·회피를 안내합니다(계정 레벨 `Delegate`만 원클릭 회수).
- 퍼블릭 솔라나는 2027년 2월 시행 개정 전자증권법상 법정 등록 원장이 아니며, ProofGate의 Token-2022 기능은 **권한·확장 보안 체크리스트 및 오프체인 감사 참조 도구**입니다.
- 호스팅 Vercel 크론은 일 1회 스냅샷 + 수동 웹훅 테스트 용도이며, 1초 단위 실시간 Squads 감시는 오픈소스 CLI WebSocket 데몬을 사용합니다.
- 공개 웹 콘솔의 `/api/rpc-guard`는 동시 심사 시 서로 잠금 간섭이 생기지 않도록 `X-ProofGate-Session` 단위 샌드박스로 격리되며, 실제 프로덕션 AI 에이전트는 단일 로컬 프로세스(`npx proofgate rpc-guard --state-file`)로 운영합니다. Chrome 확장은 기본 `retail-strict`(토글형 Hard-Deny)이며 기관·AI 프로필은 `CRITICAL REJECT` 시 강제 잠금을 상시 적용합니다.

## 5. 제출 링크 (제출 준비 완료 — 수동 제출 전 최종 확인용)
- **Public GitHub Repo (`eclipse1228/pgate-solana`):** https://github.com/eclipse1228/pgate-solana
- **GitHub Release `v2.0.0` (Chrome MV3 확장 zip + `SHA256SUMS.txt`):** https://github.com/eclipse1228/pgate-solana/releases/tag/v2.0.0 *(SHA-256: `0c4d1f88d2ac5d29eb5560923fea4e36687f6899c6ac7f5e1424df92e692a830`)*
- **라이브 데모 URL (KO/EN · Arkham Intel Design System · `DESIGN.md`):** https://proofgate-busan.vercel.app
- **Chrome 확장 피싱 차단 인터랙티브 샌드박스:** https://proofgate-busan.vercel.app/phishing-demo
- **실제 메인넷 `$285M` Drift Squads v4 PDA (Solscan):** https://solscan.io/account/2QmMUBZYv2Ssm6ED73Gapt8cgn9u1HQbPaJtfYdDDAwc
- **실제 Devnet 위장 포기 Token-2022 민트 (Solscan):** https://solscan.io/token/8V5XsgrAJQpQbeMc36DPtEYwvXZVWZYrYRNkcMVjNuiJ?cluster=devnet
- **실제 Devnet RFC 6962 SPL Memo 앵커 (Slot `530,472,976`, 고정키 핀 일치):** https://solscan.io/tx/61LEbQMEAdw4RaoJdvsLUchQtt6kkgzAf7DZ5KTHV346yWUViUs7P43J8VnCqpDKAsEfQyHdk4FgLEmweo467LdU?cluster=devnet
- **발표 자료 PDF & 인터랙티브 HTML (한글 스위스 IKB · 12페이지 · CleanShot X 21:9 프레임 · Presenter Mode):** `docs/ProofGate_Busan_2026_Pitch_Deck.pdf` (`docs/pitch-deck.html`)
- **3분 실동작 데모 영상 (`2분 57초`, `1280×720` H.264 + 한국어 뉴럴 TTS, `일부 공개`):** https://youtu.be/hdlWqPD2Mr8 *(로컬 원본: `docs/videos/ProofGate_Busan_2026_Demo_3min.mp4`)*
- **3분 12장 피칭 영상 (`2분 57초`, `1280×720` H.264 + 한국어 뉴럴 TTS, `일부 공개`):** https://youtu.be/A4E8G2cjn7I *(로컬 원본: `docs/videos/ProofGate_Busan_2026_Pitch_3min.mp4`)*
- **오프라인 데모데이 (2026.12.15 화 14:00 부산 BIFC II 22층):** 참석 확정

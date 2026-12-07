# ProofGate — 3분 데모 영상 & 피칭 영상 대본 (YouTube 제출용)

> **촬영 팁:** 화면 녹화(1920x1080, 60fps) + 라이브 배포 URL 브라우저 + 터미널(`LiteSVM` 실증 15초) 조합.  
> **핵심 메시지:** *"2025~2026년 18억 달러 이상의 해킹은 컨트랙트 버그가 아니라, 지갑 화면이 '$0 변화(안전)'라고 속인 뒤 서명 직후 권한을 뺏어간 사고였습니다. ProofGate는 서명 직전에 Fail-Closed로 차단하고, 운영자 DB를 믿지 않아도 검증되는 암호학적 증거팩을 남깁니다."*

---

## PART A. 3분 데모 영상 대본 (정확히 2분 45초)

### [0:00 – 0:25] 오프닝 & 문제 제시 (Busan STO Token-2022)
- **화면:** ProofGate 라이브 콘솔 (`Pre-Sign Control Gate` 탭, 1번 시나리오 **Busan Marine Carbon STO — Token-2022 "Renouncement Theatre"** 선택 상태)
- **내레이션:**
  > "안녕하세요, Busan Blockchain Hackathon 2026 Secure the Chain 참가작 **ProofGate**입니다.  
  > 부산 해양·탄소 STO 토큰이 출시된다고 가정해 보겠습니다. 기존 보안 검사기는 Mint와 Freeze 권한이 포기됐으니 '초록불'을 띄웁니다.  
  > 하지만 ProofGate의 좌우 스플릿 스크린을 보시면, 실제 Token-2022 TLV에는 **PermanentDelegate**와 **업그레이드 가능한 TransferHook**이 숨어 있습니다. ProofGate는 **LLM 호출 0회, 0.1밀리초** 만에 Fail-Closed **REJECT** 판정을 내리고 Ed25519 서명 영수증을 발행합니다."

### [0:25 – 0:55] 실제 LiteSVM 인프로세스 익스플로잇 실증 (터미널 컷)
- **화면:** 터미널에서 `pnpm --filter @proofgate/cli exec tsx scripts/litesvm-exploit-replay.ts` 실행 결과 하이라이트
- **내레이션:**
  > "단순 경고가 아닙니다. 실제 인프로세스 솔라나 가상머신 **LiteSVM**에서 증명합니다.  
  > 1번 증명: SlowMist $3M 피싱과 같은 `SystemProgram::Assign`은 잔액 변화가 `0 SOL`인데 실행 직후 피해자가 자기 `1 SOL`을 빼려 하자 **`PERMANENTLY LOCKED OUT = true`**로 영구 잠김이 발생합니다.  
  > 2번 증명: Mint/Freeze가 모두 포기된 Token-2022 민트에서 `PermanentDelegate`가 볼트 소유자 서명 없이 `BurnChecked`를 날리자 **100만 STO가 즉시 0 STO로 소각**됩니다. ProofGate는 두 공격 모두 서명 직전 1ms 이내에 차단합니다."

### [0:55 – 1:35] 멀티체인 확장 시연 (Solana Drift/Kiln → EVM Bybit → Sui Cetus → AI Agent)
- **화면:** 좌측 시나리오 클릭하며 스플릿 스크린 전환
  1. **Solana Kiln $41.5M:** UI는 `DeactivateStake`만 표시 → 실제 바이트는 `Stake::Authorize(Withdrawer)` 숨김 → **INTENT_PAYLOAD_MISMATCH REJECT**
  2. **Solana Drift $285M:** Durable Nonce + BPF Upgrade Authority → **SOL_DURABLE_NONCE_AUTHORITY_COMBO REJECT**
  3. **EVM Bybit $1.46B:** 화면은 "30,000 ETH 이체" → 실제 calldata는 `Safe::execTransaction(DELEGATECALL)` + `upgradeTo` → **REJECT** (재귀 MultiSend까지 차단)
  4. **Sui/Move Cetus $223M** & **AI Agent MCP/x402:** 동일한 정규화 스키마로 3번째 VM과 AI 에이전트 키 유출까지 한 화면에서 통제
  5. **Clean Busan Port Transfer (2.5 SOL):** 정상 정산 송금은 **ALLOW** (오탐 0%)

### [1:35 – 2:05] 실시간 Solana Mainnet Token-2022 RPC 라이브 검사
- **화면:** `Live Token-2022 & Devnet RPC` 탭 → **"PYUSD (Mainnet Token-2022)"** 버튼 클릭 → 라이브 RPC 응답 표시 → 이어서 **"USDC (Mainnet SPL)"** 클릭 (ALLOW)
- **내레이션:**
  > "지금 보시는 것은 목업이 아니라 실제 솔라나 메인넷 실시간 RPC 검사입니다. 메인넷 **PYUSD** 민트를 조회하자 1초 만에 온체인 TLV에서 `PermanentDelegate`와 `MintCloseAuthority`를 정확히 추출합니다. 데모데이 당일 부산 RWA 팀이 만든 민트 주소를 그대로 붙여넣어도 즉시 검증됩니다."

### [2:05 – 2:35] 안암145 핵심 — Zero-Trust Evidence Pack 변조 공격 라이브 시연
- **화면:** `Zero-Trust Evidence Pack` 탭 → 초록색 `VERIFICATION PASSED` 확인 → **"Delete 1 REJECT"** 클릭 → 즉시 빨간색 `SEQUENCE_GAP / CHAIN_LINK_BROKEN / COUNT_MISMATCH` 적발 → **"Rogue-Key Rewrite"** 클릭 → 즉시 `SIGNER_UNTRUSTED` 적발!
- **내레이션:**
  > "거절된 트랜잭션은 온체인에 남지 않습니다. 만약 해킹당한 운영자 서버가 DB에서 거절 기록 1건을 몰래 지우거나, 심지어 가짜 Ed25519 키로 전체 체인을 위조해 다시 서명해도, ProofGate의 **브라우저 오프라인 독립 검증기**는 고정된 게이트 공개키와 해시체인만으로 서버를 전혀 신뢰하지 않고 100% 적발합니다."

### [2:35 – 2:45] 벤치마크 수치 & 마무리
- **화면:** `Benchmark & Threat Model` 탭 → **"Re-Run Benchmark Live"** 클릭 (`52/52 독립 적대적 홀드아웃 · TPR 100% · FPR 0% · p50 88μs · 0 LLM · 7/7 변조 적발`)
- **내레이션:**
  > "데모 프리셋과 완전히 분리된 52개 독립 적대적 홀드아웃 벤치마크에서 오탐 0%, 미탐 0%, 중간 지연시간 88마이크로초를 달성했습니다. 부산 STO와 글로벌 기관 커스터디의 마지막 안전장치, ProofGate였습니다. 감사합니다."

---

## PART B. 피칭 영상 구성 (3~4분, PDF 장표 화면 공유)

1. **Hook (20초):** Bybit $1.46B, Drift $285M, Kiln $41.5M, Token-2022 위장 포기의 공통점 — *"코드는 멀쩡했고, 지갑 프리뷰는 '$0 변화'라고 속였다."*
2. **Why Current Tools Fail (30초):** LLM 챗봇(망 분리 불가/비결정적), 사후 모니터링(이미 탈취된 뒤), 커스터디 지갑 대체(기관 HSM과 충돌), Mint/Freeze만 보는 러그체커.
3. **ProofGate Solution (45초):** Non-custodial Pre-Sign Fail-Closed Gate + 단일 멀티체인 정규화 엔진(Solana·EVM·Sui·x402) + 제3자 독립 검증 Hash-Chain Evidence Pack.
4. **Technical Depth & Red-Team Hardening (45초):** v0 ALT Fail-Closed, CPI 내부 명령어 전수 디코딩, Safe `CALL`/`MultiSend` 재귀 검사, Token-2022 2nd-hop BPF 검사, LiteSVM 실증, 52개 독립 적대적 홀드아웃(`p50 88μs`, `0 LLM`), 정직한 Out-of-Scope 명시.
5. **Busan STO & Global Business Model (40초):**
   - **국내(부산):** DB증권·마리나체인형 STO 발행/커스터디 게이트웨이 → 부산 블록체인 허브 입주 + BIFC 시험검증실/TTA 인증 연동
   - **해외(미국 / Draper X):** 미국 적격 커스터디·거래소·Safe/Squads 트레저리·x402 AI 에이전트 플랫폼용 On-Prem 라이선스(100% MIT/Apache 클린 스택).
6. **Closing (15초):** 라이브 데모 URL & 오픈소스 GitHub 공개 안내, 12/15 BIFC 데모데이 참석 확약.

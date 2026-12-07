# ProofGate v2 — Fish Audio 한국어 TTS 영상 3종 제작 대본 (제출용)

> **제작 원칙:** 모든 영상은 완성된 **Style B Swiss IKB 피치덱 PDF (`docs/ProofGate_Busan_2026_Pitch_Deck.pdf`)** 승인 후, **Fish Audio 자연스러운 한국어 TTS**로 음성을 생성하고 실제 1440×900 / 1920×1080 라이브 녹화 및 터미널 실증 화면을 합성합니다.
>
> **3종 영상 구성:**
> 1. **60초 첫 접속 가이드 영상 (`QuickStartGuideModal` 내장용)** — 심사위원이 라이브 URL에 접속하자마자 클릭 없이 60초 안에 전체 기능을 파악할 수 있는 가이드
> 2. **3분 기술 데모 영상 (YouTube 일부공개 제출용)** — 실제 라이브 콘솔 + 실제 메인넷/데브넷 RPC + `rpc-guard` CLI + `LiteSVM` 인프로세스 실증
> 3. **3분 피칭 영상 (YouTube 일부공개 제출용)** — Style B Swiss 10장 PDF 슬라이드 + Fish Audio 한국어 TTS 내레이션

---

## PART A. 60초 첫 접속 가이드 영상 (라이브 웹 모달 내장용 · 정확히 58초)

- **[0:00 – 0:12] 인트로 (1440×900 SOC 콘솔 전체 화면)**
  > "안녕하세요. 솔라나 서명 경계의 실행 전 보안 방화벽, ProofGate에 오신 것을 환영합니다. 회원가입 없이 지갑 사용자·부산 STO 심사역·AI 에이전트 개발자 역할을 바로 선택하고, Phantom 지갑을 읽기 전용으로 연결해 60초 안에 전체 기능을 체험하실 수 있습니다."
- **[0:12 – 0:24] 코스 ① 메인넷 Drift $285M Squads v4 PDA 실증**
  > "상단 옴니 입력창에 실제 솔라나 메인넷 Drift 해킹의 Squads v4 PDA를 클릭해 보세요. AGPL SDK 없이 100% MIT Borsh 디코더가 프로포절 7번 내부의 `update_admin` 탈취를 1밀리초 만에 차단하고, 권한 전이 그래프로 보여줍니다."
- **[0:24 – 0:36] 코스 ② 부산 STO Token-2022 위장 포기 (실제 Devnet 민트)**
  > "두 번째 탭에서는 실제 솔라나 데브넷에 배포한 위장 포기 STO 민트를 검사합니다. Mint와 Freeze가 포기돼 있어도 숨겨진 PermanentDelegate를 적발해 상장 불가 판정을 내리며, 반대로 규제 발행사 Paxos PYUSD는 오탐 없이 정책 보류로 정확히 분리합니다."
- **[0:36 – 0:48] 코스 ③ AI 에이전트 로컬 RPC 방화벽 & 무신뢰 머클 검증**
  > "세 번째 탭에서는 AI 에이전트의 0솔 Assign 탈취를 JSON-RPC -32002로 실행 직전에 차단합니다. 우측 패널에서는 서버 DB 변조 버튼으로 7종 변조 적발과 실제 데브넷 Slot 530,368,078 SPL Memo 앵커를 직접 확인하실 수 있습니다."
- **[0:48 – 0:58] 아웃트로 (원클릭 버튼 하이라이트)**
  > "지금 바로 모달 아래의 원클릭 버튼을 눌러, 혹은 심사위원님의 솔라나 민트 주소나 트랜잭션을 붙여넣어 직접 테스트해 보세요."

---

## PART B. 3분 기술 데모 영상 (YouTube 제출용 · 정확히 2분 50초)

### [0:00 – 0:25] 훅 & 라이브 콘솔 진입 (`https://proofgate-busan.vercel.app`)
- **화면:** 라이브 URL 접속 → 60초 가이드 모달 잠깐 보여준 뒤 닫고 1440×900 3-패널 SOC 콘솔 진입
- **TTS:**
  > "안녕하세요. Busan Blockchain Hackathon 2026 Secure the Chain 트랙 참가작 **ProofGate**입니다.  
  > 2026년 4월 Drift 2억 8,500만 달러, Kiln 4,150만 달러, SlowMist 300만 달러 Assign 피싱까지. 최근 솔라나 대형 사고의 공통점은 컨트랙트 버그가 아니라 **지갑 프리뷰가 '$0 변화'라고 속인 뒤 서명 직후 권한을 뺏어간 것**이었습니다.  
  > ProofGate는 LLM 호출 0회, 1밀리초 이내에 서명 직전에서 Fail-Closed로 차단하고, 서버를 믿지 않아도 검증되는 RFC 6962 암호학적 블랙박스를 남깁니다."

### [0:25 – 0:58] 라이브 데모 ① 메인넷 Drift $285M Squads v4 PDA + Lighthouse 가드 생성
- **화면:** 상단 옴니바에서 **Drift $285M Squads v4 PDA (`2QmMUB...DDAwc`)** 클릭 → 메인넷 실시간 조회 → `REJECT` 판정 + Authority Flow Graph (`Squads v4` → `Drift::update_admin` → `H7Pi...7ZgL`) + **Lighthouse Guard TX 생성** 버튼 클릭 (`050002...` 실제 바이너리 헥스 출력)
- **TTS:**
  > "지금 보시는 것은 목업이 아니라 실제 솔라나 메인넷 Drift 해킹의 Squads v4 VaultTransaction PDA 실시간 조회입니다. AGPL 의존성을 완전히 배제한 100% MIT Borsh 디코더가 프로포절 7번 내부의 `update_admin` 명령과 공격자 주소를 1밀리초 만에 복원해 REJECT합니다. 동시에 원클릭으로 솔라나 Lighthouse 바이너리 어설션 가드 트랜잭션까지 즉시 생성해 방어까지 완결합니다."

### [0:58 – 1:32] 라이브 데모 ② 부산 STO Token-2022 위장 포기(실제 Devnet) vs Paxos PYUSD(실제 Mainnet) + Anchor IDL 감사
- **화면:** 모드 2 **`Busan STO & Program Gate`** 전환 → 실제 Devnet 민트 **`8V5X...NuiJ`** 검사 (`REJECT / DO_NOT_LIST` + 한국 전자증권법 제21318호 체크리스트) → 이어서 메인넷 **Paxos PYUSD** (`HOLD`, 오탐 0) & **Circle USDC** (`ALLOW / LIST`) 비교 → 하단 **Anchor IDL 9-Rule 감사**에서 취약 IDL 차단 및 메인넷 Drift BPF 업그레이드 권한 실시간 추출
- **TTS:**
  > "부산 STO 발행·상장 심사 워크플로우입니다. 저희가 실제 솔라나 데브넷에 배포한 위장 포기 STO 민트를 조회하면, Mint와 Freeze가 모두 포기돼 있는데도 TLV에 숨은 PermanentDelegate를 잡아내 상장 불가 판정을 내립니다. 반면 실제 메인넷 Paxos PYUSD는 공시된 규제 준수 키를 대조해 오탐 없이 정책 보류로 분리하고, Circle USDC는 정상 상장 승인합니다. 같은 화면에서 Anchor IDL 9개 결정론적 취약점 감사와 메인넷 BPF 업그레이드 권한 감시까지 원스톱으로 제공합니다."

### [1:32 – 2:02] 라이브 데모 ③ AI 에이전트 RPC 방화벽 (`-32002`) + Zero-Fixture `LiteSVM` 실증 (터미널 컷)
- **화면:** 모드 3 **`AI Agent RPC Firewall`**에서 정상 0.01 SOL 송금 `ALLOW` vs $0 `Assign` 탈취 `BLOCKED (JSON-RPC -32002)` 라이브 시연 → 터미널 컷 전환하여 `pnpm litesvm` 실행 (`PERMANENTLY LOCKED OUT = true` + `1,000,000 STO -> 0 STO` 소각 후 ProofGate 선제 차단 출력)
- **TTS:**
  > "AI 에이전트와 지갑을 위한 로컬 JSON-RPC 방화벽입니다. `SOLANA_RPC_URL` 한 줄만 교체하면 정상 송금은 통과시키고, $0 잔액 변화로 위장한 `Assign` 탈취는 서명·브로드캐스트 직전에 JSON-RPC -32002로 차단합니다. 실제 인프로세스 솔라나 가상머신 LiteSVM에서 실행해 보면, 차단하지 않았을 때 피해자 지갑이 영구 잠김되고 100만 STO가 즉시 소각되는 익스플로잇을 ProofGate가 1밀리초 만에 막아내는 것을 결정론적으로 실증합니다."

### [2:02 – 2:35] 라이브 데모 ④ ANAM145 무신뢰 RFC 6962 블랙박스 + 7/7 변조 적발 + 실제 Devnet SPL Memo 앵커
- **화면:** 우측 **Cryptographic Proof Rail** → RFC 6962 머클 트리 SVG 시각화 → **변조 공격 드롭다운**에서 `Delete 1 REJECT` 및 `Rogue-Key Rewrite` 실행 시 즉시 빨간색 `TAMPER DETECTED` → 하단 **Verify On-Chain Anchor** 클릭하여 실제 Devnet Slot `530,368,078` SPL Memo 트랜잭션(`2rKGVA...ntxJ`) 온체인 검증 통과 & Solscan 링크 표시
- **TTS:**
  > "마지막으로 거절된 트랜잭션은 블록체인에 남지 않는다는 맹점을 해결했습니다. 서버 전용 Gate Ed25519 키와 별도 Policy Admin 키를 분리해 브라우저 JS 번들 비밀키 노출을 0건으로 막았고, 해킹당한 운영자가 DB에서 거절 기록 1건을 지우거나 위조 키로 체인을 재서명해도 브라우저 오프라인 검증기가 7종 변조를 100% 적발합니다. 방금 보신 머클 루트는 실제 솔라나 데브넷 슬롯 530,368,078에 SPL Memo로 고정되어 누구나 Solscan에서 교차 검증할 수 있습니다."

### [2:35 – 2:50] 마무리 & 데모데이 안내
- **화면:** 17/17 E2E 검증 리포트 하이라이트 + 라이브 URL (`https://proofgate-busan.vercel.app`)
- **TTS:**
  > "53개 독립 적대적 홀드아웃에서 미탐 0%, 오탐 0%, 18개 Track 03 심사 시뮬레이션 E2E 전 항목을 통과했습니다. 지금 바로 웹 콘솔에서 지갑을 연결하거나 역할을 선택해 직접 테스트해 보실 수 있습니다. 솔라나 서명 경계의 실행 전 방화벽, ProofGate였습니다. 감사합니다."

---

## PART C. 3분 피칭 영상 대본 (Style B Swiss 10장 PDF · 정확히 2분 56초)

> 각 슬라이드의 정확한 타임스탬프와 한국어 내레이션 원문은 [docs/pitch-deck.html](./pitch-deck.html)의 각 `<section class="slide" data-note="...">` 속성에 1:1로 동기화되어 있습니다.

| 슬라이드 | 시간 | 핵심 내용 |
|---|---|---|
| **01. 표지 (IKB)** | 0:00–0:15 | ProofGate v2 정의 — 솔라나 서명 경계 실행 전 방화벽 & RFC 6962 무신뢰 블랙박스 |
| **02. 문제 정의** | 0:15–0:35 | Drift $285M · Kiln $41.5M · SlowMist $3M — "$0 잔액 변화" 뒤에 숨은 권한 탈취 맹점 |
| **03. 솔루션 아키텍처** | 0:35–0:55 | Non-Custodial Pre-Sign Gate 4단 파이프라인 (0 LLM · 0.088ms · 100% MIT) |
| **04. 1440×900 SOC 콘솔** | 0:55–1:12 | Omni-Input + Authority Flow Graph + 60초 첫 접속 가이드 모달 |
| **05. Squads v4 · Anchor IDL · Lighthouse** | 1:20–1:45 | 실제 메인넷 Drift PDA 1ms Borsh 디코딩 + Anchor IDL 9규칙/BPF 감시 + 주소 오염·Lighthouse |
| **06. RFC 6962 무신뢰 블랙박스 & 정직한 범위** | 1:45–2:05 | 서버 키 격리 + 별도 Admin 정책 키 + 7/7 DB 변조 적발 + 실제 Devnet Slot 530,368,078 앵커 + Out-of-Scope |
| **07. 부산 STO 체크리스트 & 한국 규제 정합성** | 2:05–2:20 | 실제 Devnet 위장 포기 STO 민트(`8V5X…NuiJ`) vs Paxos PYUSD 무오탐 + 전자증권법 제21318호 + LiteSVM |
| **08. AI 에이전트 방화벽 & 글로벌 확장** | 2:20–2:36 | `proofgate rpc-guard` (-32002 차단) + x402 바이트 교차 대조 + 부산→글로벌(Draper X) 확장 |
| **09. 18/18 E2E & 검증 지표** | 2:36–2:46 | Track 03 4대 축 + 비수탁 지갑 스캔 + 레드팀 SSRF/Batch 방어 18/18 E2E 전원 통과 · 53/53 홀드아웃 · 100% MIT |
| **10. 라이브 핸드오프 (IKB)** | 2:46–2:56 | `https://proofgate-busan.vercel.app` 즉시 체험 안내 + 12/15 BIFC II 22층 데모데이 확정 |

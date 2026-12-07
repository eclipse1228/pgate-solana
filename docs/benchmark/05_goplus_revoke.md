# ProofGate v2 벤치마크 — GoPlus Security & Revoke.cash

> 병렬 Web3 Security UX & API 벤치마크 · Agent 5/5
> 대상: **GoPlus Security** (`gopluslabs.io`) & **Revoke.cash** (`revoke.cash`)
> 작성일: 2026-12-07 · ProofGate v2 라이브: https://proofgate-busan.vercel.app

---

## ① GoPlus Security — "O/X 체크리스트 UI"의 정체와 Solana Token Security API 해부

### 1-1. 결론부터: GoPlus의 "O/X 체크리스트"는 **무료 실시간 스캐너가 아니라 유료 AI 감사 서비스**다

`gopluslabs.io`를 루트부터 추적한 결과, GoPlus 보안 체크리스트 UI는 크게 **세 갈래**로 분화되어 있으며, 흔히 "O/X 체크리스트 + Pass/Warn/Fail 그룹핑"으로 묘사되는 UX는 **DeepScan "Token Self-Check" 유료 상품**에 해당한다.

| 제품 | URL | 무료? | UX 형태 | 실시간? |
|---|---|---|---|---|
| **Token Security Detection** (콘솔) | `console.gopluslabs.io/token-security` | 무료 | EVM 전용 주소 입력 + "Check" 버튼 (60+ EVM 체인 탭) | 즉시 |
| **DeepScan Token Self-Check** | `deepscan.gopluslabs.io/token-self-check` | **유료 $99 / 건** | **체크리스트(Pass/Warn 항목) + Security Score + Key Findings + Conclusion** | 10–30분 (AI) |
| **Security API** (`token_security`) | `api.gopluslabs.io/api/v1/solana/token_security` | 무료(rate-limit) | JSON 레이어 (status/malicious_address) | 즉시 |

- **유료 Token Self-Check 상품 페이지가 스스로 밝히는 산출물**(`token-self-check` 페이지 본문 발췌):
  > "**Checklist Output** — Show pass items, warning items, and descriptions in a clear checklist format."
  > 결과 예시: `Security Score 85/100, medium-risk` · `Key Finding: Owner permission requires review` · `Conclusion: 3 medium risks found`
- 즉, **GoPlus가 "O/X 체크리스트"를 상품의 핵심 산출물로 마케팅**하지만, 이는 (a) 유료이고 (b) AI 비동기 감사(10–30분)이며 (c) "Pass/Warn" 2단계 그룹핑이지 **ProofGate의 결정적 PASS/WARN/FAIL 3단계 + 규제 발행사 예외처리**와는 완전히 다른 레이어다.

### 1-2. 무료 콘솔(`console.gopluslabs.io/token-security`) — **Solana 미지원**

무료 실시간 주소 검사 콘솔은 `Enter Token Address` 입력창 + `Check` 버튼 + 체인 탭으로 구성된다. 체인 탭을 전수 추출한 결과 **전부 EVM 계열**(Ethereum, BSC, Arbitrum, Polygon, Base, Optimism, Avalanche, Tron, Sonic, Monad, … )이며 **Solana는 체인 탭에 등장하지 않는다**. DeepScan 홈의 "지원 네트워크" 배지에 `SOL · NEW`가 표기된 것처럼, **Solana는 API 전담이며 UI 콘솔에서는 아직 1급 시민이 아니다.**

> **ProofGate 함의:** Solana 네이티브 STO/지갑 보안 UX에서 GoPlus UI는 직접 경쟁자가 아니다. 경쟁은 "API 응답 필드 해석" 레이어에서 벌어진다.

### 1-3. 실제 Solana Token Security API 필드 해부 (라이브 응답, PYUSD `2b1kV6…24GXo`)

`GET https://api.gopluslabs.io/api/v1/solana/token_security?contract_addresses=2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo`
응답 포맷(`code/message/result[<address>]`), `code:1, message:"ok"`. `result.<address>` 하위의 **전체 필드 셋**:

| 필드 | 타입 | PYUSD 실제 값 | 의미 |
|---|---|---|---|
| `mintable` | `{authority[], status}` | `status:"1"`, authority `DRXA1…ApX` | 발행 권한 활성 여부 |
| `freezable` | `{authority[], status}` | `status:"1"`, authority `2apBG…YJjk` | 동결 권한 |
| `closable` | `{authority[], status}` | `status:"1"`, authority `2apBG…YJjk` | 민트 폐쇄 권한 |
| `metadata_mutable` | `{metadata_upgrade_authority[], status}` | `status:"1"`, `2apBG…YJjk` | 메타데이터 변경 권한 |
| `balance_mutable_authority` | `{authority[], status}` | `status:"1"`, `2apBG…YJjk` | 잔액 변경 권한(TransferHook 등 확장 제어) |
| `transfer_hook` | `array` | `[]` (빈 배열) | TransferHook 프로그램(CPI) 존재 여부 |
| `transfer_hook_upgradable` | `{authority[], status}` | `status:"1"`, `2apBG…YJjk` | 후크 프로그램 업그레이드 권한 |
| `transfer_fee` | `{current_fee_rate, scheduled_fee_rate[]}` | `fee_rate:"0"` | 전송 수수료 |
| `transfer_fee_upgradable` | `{authority[], status}` | `status:"1"`, `2apBG…YJjk` | 수수료 권한 변경 가능 여부 |
| `default_account_state` | `string` | `"1"` | 계정 기본 상태(동결 등) |
| `default_account_state_upgradable` | `{authority[], status}` | `status:"1"` | 기본 상태 변경 권한 |
| `non_transferable` | `string` | `"0"` | 전송 금지 여부 |
| `metadata` | `{name, symbol, description, uri}` | `name:"PayPal USD", symbol:"PYUSD"` | 토큰 메타데이터 |
| `creators` | `array` | `[]` | Metaplex 크리에이터 |
| `trusted_token` | `int` | `1` | GoPlus 신뢰 토큰 여부(1=true) |
| `holder_count` / `holders` | `int` / `array` | `59316` / top-10 | 홀더 분포 (집중도 판단용) |
| `lp_holders` | `array` | `[]` | LP 홀더 |
| `dex` | `array(10)` | Orca/Raydium 풀 10개 | DEX 유동성/가격/거래량 |
| `total_supply` | `string` | `757763831.048774` | 총 공급량 |

**핵심 해부 포인트:**

1. **이진 `status` 문자열("1"/"0") 방식** — 각 권한 필드가 `{authority:[{address, malicious_address}], status:"1"}` 형태다. `status:"1"`은 **"권한이 활성(취약)"**을 의미한다.
2. **`malicious_address`(0/1) 플래그** — authority 주소가 GoPlus 악성 주소 DB에 등재됐는지 여부를 별도 판정. 단, 단순 "권한 보유 여부" O/X만 제공하고, **"이 권한이 규제 공시된 합법 발행사의 키와 일치하는가" 같은 의미적 판정은 하지 않는다.**
3. **`transfer_hook` 은 "프로그램 목록 배열"만 반환** — 후크 프로그램이 `null`이어도 `transfer_hook_upgradable.status:"1"`(변경 권한 활성)이 따로 잡히는 **2-hop 업그레이드 위험**을 ProofGate처럼 명시적으로 풀어주지 않는다.
4. **`transfer_hook_upgradable` / `transfer_fee_upgradable` / `default_account_state_upgradable` 같은 "upgradable" 계열**이 별도 필드로 분리되어 있음 → ProofGate의 "후크/수수료 변경 권한" 체크와 대응되지만, GoPlus는 **"upgradable=활성"이면 무조건 빨간불**이고 규제 발행사의 공시 키 일치라는 **정책 분기(policy split)가 없다.**
5. `trusted_token:1` — PYUSD 같은 규제 스테이블에 대한 **화이트리스트 시그널**을 제공하나, 이는 정적 라벨(신뢰 토큰 여부)이지 **온체인 권한 키 ↔ 발행사 공시 키의 실시간 대조**가 아니다.

### 1-4. GoPlus의 Pass/Warn/Fail "그룹핑"과 위험 카운트 UX

- **무료 콘솔/API**: 권한별 위험을 각 필드의 `status` O/X로 **평면 나열**한다. 위험도 "그룹핑(Pass/Warn/Fail)"의 시각적 계층은 없고, **컴포짓 스코어(0–100) 같은 상위 집계**도 API에서 직접 노출되지 않는다.
- **유료 Self-Check**: `Security Score 85/100` + `Key Findings` + `Conclusion: 3 medium risks found` 형태로 **위험 개수 집계 + 단일 스코어**를 제공한다. 즉 **"위험 카운트 + 점수" 중심의 UX**이고, ProofGate처럼 **개별 TLV 항목을 결정적 PASS/WARN/FAIL로 색상 그룹핑**하는 테이블은 없다.

---

## ② Revoke.cash — 지갑 연결 · Watch-Only · 위험 권한 테이블 UX 해부

### 2-1. 랜딩 & 단일 CTA

- 랜딩 문구: **"Take Back Control of Your Wallet. Inspect and revoke token approvals to protect your wallet from exploits and scams."**
- **단일 1차 CTA: "Get Started"** + 우상단 "Connect Wallet" 버튼. 소셜프루프(Beau/프로젝트 추천사) + 지표(`70+ networks`, `$140M+ protected`, `2M+ users`, `20M+ approvals revoked`)로 신뢰를 축적.
- "How To Revoke" 3단계 가이드: **① Connect → ② Inspect → ③ Revoke**. (지갑 연결 또는 "enter an address in the search bar" — **watch-only 주소 검색을 공식 플로우에 명시**)

### 2-2. Watch-Only 주소 검색 (비수탁, 연결 불필요)

직접 검증: `/address/0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045` (vitalik.eth) 접근 시 —
- 우상단 상태: **"vitalik.eth · Not Connected"** → **지갑을 연결하지 않아도 주소만으로 전체 승인 내역을 즉시 조회** 가능.
- **체인 탭(Ethereum/BNB Chain/Base) + 승인 건수 병렬 로딩**("Ethereum Loading…", "Base 33 approvals") — 멀티체인 approvals를 체인별로 동시에 프리패치.
- 헤더 통계: **"APPROVALS 33" · "VALUE AT RISK $0"** — 위험 노출 금액을 최상단에 즉시 노출.

### 2-3. 위험 권한(Approvals) 테이블 — 정밀 해부

테이블 컬럼(좌→우): `Asset · Type · Approved Amount · Value at Risk · Approved Spender · Risk · Last Updated · Actions`

| 컬럼 | 동작/의미 |
|---|---|
| **Asset** | 토큰 심볼 + 잔액 (DRONE, poopycoin, IDOS, MOM…) |
| **Type** | `Token` / `NFT` (승인 유형) |
| **Approved Amount** | `Unlimited` ← **무제한 승인은 별도 강조(최고 위험 시그널)** |
| **Value at Risk** | `$0.00` / `Unknown` (미상장 시 Unknown) |
| **Approved Spender** | 스팬더 이름 + 축약 주소 (`Uniswap V3 0x262666…41e481`) |
| **Risk** | `Unknown` 배지 (위험 등급) |
| **Last Updated** | `2026. 05. 02. 오전 02:44:33` 상대/절대 시각 |
| **Actions** | `Revoke` (개별 해지) |

- **정렬/필터/접기**: "Sort Last Updated: Newest to Oldest", "Collapse All", 체인 탭, `+75 / 78 loaded / 5 loading / 1 failed` 로딩 상태 투명 표기.
- **페이지네이션**: "Showing 1 to 25 of 33 results · Show 25 · Page 1 of 2".
- **멀티셀렉트 "Revoke Selected"**: 체크박스 일괄 해지 (무료는 `$1.50/batch`, Premium/Ultimate은 무료).
- **탭 구조**: `Approvals / History / Delegations / Exploits` — 승인·히스토리·위임·익스플로잇을 분리.

### 2-4. Revoke.cash UX의 본질

Revoke.cash는 **"지갑이 아니라 '토큰 승인(approval)'을 자산으로 보는 읽기 전용 대시보드"**다. 핵심 설계 원칙:
1. **연결 없이도 주소만으로 100% 조회**(watch-only = 기본 경로).
2. **"Unlimited" 무제한 승인**을 최상위 위험으로 시각 강조.
3. **"Value at Risk"($)를 최상단에 노출**해 사용자가 즉시 긴장감을 갖게 함.
4. **멀티체인 병렬 로딩 + 로딩 상태의 투명한 표기(loaded/loading/failed)**.
5. **위험 해지 액션(Revoke)을 테이블과 동일 레이어에 인라인 배치**.

---

## ③ ProofGate v2 대비 보완점 & ProofGate의 독보적 우위

### 3-1. ProofGate v2 현재 UX (비교 기준)

- **지갑 연결** (`WalletConnectModal.tsx`): Phantom/Solflare/Backpack 감지 → **읽기 전용(서명 요청 없음)** 연결 + **Watch-Only 주소 직접 입력** + **심사위원 데모 세션**(Paxos Compliance Watch, Demo Devnet STO Operator). 100% 비수탁임을 상단 강조.
- **지갑 스캔** (`/api/wallet-scan/route.ts`): SOL 잔액 + **owner(SystemProgram) reassign 감지**(Assign 잠금) + 보유 Token-2022 민트 TLV 스캔(PermanentDelegate/TransferHook) + 최근 서명 수 + 서버 서명 RFC 6962 영수증. **fail-closed + 규제 발행사 공시 키 대조.**
- **STO 체크리스트** (`StoAndProgramPane.tsx` + `solana-token2022.ts`): 6개 TLV 항목을 **PASS/WARN/FAIL 3단계 + 빨강/주황/초록 색상 배지**로 그룹핑. 최상단에 `LIST / HOLD / DO_NOT_LIST` **3단계 결정 스탬프**. `RENOUNCEMENT THEATRE` 배지. 행 확장 시 `KEY · RAW · 소견` 표시.

### 3-2. 보완점 (두 경쟁사 대비 ProofGate가 채울 갭)

| # | 보완점 | 근거(경쟁사) |
|---|---|---|
| 1 | **"Value at Risk($) / 위험 노출 총액" 상단 헤더 부재** — 지갑 스캔 후 "위험에 노출된 자산 규모"를 즉시 보여주지 않음 | Revoke.cash의 `VALUE AT RISK $0` |
| 2 | **멀티체인/멀티민트 병렬 로딩 상태 전달 부족** — 스캔 중 "loaded/loading/failed" 투명 표기가 없음 | Revoke.cash의 `78 loaded / 5 loading / 1 failed` |
| 3 | **스캔 항목별 "Unlimited/무제한"류 최고 위험 강조 부족** — PermanentDelegate의 "전액 소각 가능"은 있으나 "무제한 노출" 시각 시그널이 약함 | Revoke.cash의 `Unlimited` 강조 |
| 4 | **GoPlus처럼 "위험 개수 집계 + 단일 점수" 결여** — ProofGate는 verdict 기반이라 컴포짓 스코어가 없음(의도적일 수 있음) | GoPlus `Security Score 85/100` |
| 5 | **홀더/LP 농도 정보 부재** — STO 심사 시 홀더 집중도(탑홀더 %)가 러그 판단에 핵심인데 ProofGate 체크리스트에 없음 | GoPlus `holders[].percent`, `holder_count` |

### 3-3. ProofGate의 독보적 우위 (경쟁사가 못하는 것)

1. **결정적(Deterministic) + Fail-Closed + 오프라인 재현** — ProofGate는 LLM 없이 core 엔진이 `PASS/WARN/FAIL`을 결정하고, `policyHash/payloadHash/evidenceReceipt(RFC 6962 서명)`로 **감사 재생산 + 부인방지**가 가능. GoPlus(유료 AI, 프롬프트 의존)와 Revoke(해지 액션만, "위험 등급"은 `Unknown`으로 오탐 회피) 모두 이 수준의 **암호학적 증거 사슬을 제공하지 못함.**
2. **규제 발행사 공시 키 대조(정책 분기)** — ProofGate는 PYUSD/USDG/USDP의 `publishedComplianceAuthority`(Paxos `2apBG…YJjk`)를 **온체인 키와 실시간 대조**해, "PermanentDelegate 활성"을 `REJECT`(러그)가 아니라 `HOLD`(공시 규제 발행사)로 **오탐 없이 분류**한다. GoPlus `trusted_token:1`은 정적 라벨일 뿐 키 대조가 아니다. **이것이 ProofGate의 가장 큰 차별점.**
3. **"Renouncement Theatre" 탐지** — Mint/Freeze가 포기(green)된 상태에서 PermanentDelegate가 살아있는 **위장 러그**를 잡아낸다. GoPlus는 mintable/freezable/`balance_mutable_authority`를 **평면 나열**할 뿐 "포기 위장 + 숨은 압류권"이라는 **조합 추론을 하지 않는다.**
4. **`DO_NOT_LIST / HOLD / LIST` 3단계 결정 스탬프** — GoPlus의 Pass/Warn 2단계, Revoke의 `Unknown` 회피와 달리 **"상장/예치 가능 여부"라는 실행 가능한 최종 결정**을 내린다.
5. **서명 요청 0 + 보안 포스처(Assign 잠금) 통합 스캔** — 지갑 "토큰 승인"만 보는 Revoke와 달리, ProofGate는 **지갑 소유권 자체가 재배정(Assign 잠금)됐는지**까지 감지한다(토큰 승인 카테고리를 넘어선 공격 표면).

---

## ④ ProofGate에 즉시 차용할 Top-3 개선안

> 우선순위: 비용 낮음 → 높음, 임팩트 높음 → 기준으로 선정.

### 1. **지갑/민트 스캔 결과에 "Value at Risk 총액 + 위험 노출 카운트" 헤더 추가** (Revoke.cash 차용)
- `wallet-scan` 응답에 이미 `token2022AccountsCount`, `scannedToken2022Mints`가 있으므로, "위험(HOLD/REJECT) 민트 수" 및 "해당 민트 보유 잔액 합산($ 환산은 선택)"을 헤더 배지로 노출.
- 예: `⚠️ 위험 노출 2개 민트 · 영구 위임 압류권 1건` — Revoke의 `VALUE AT RISK`/`APPROVALS 33` 패턴을 Solana 민트 단위로 변환.

### 2. **STO 체크리스트에 PASS/WARN/FAIL 집계 배지 + "위험 카운트" 요약 라인 추가** (GoPlus 차용)
- 현재 `StoIssuanceChecklist.rows`에 `status`가 이미 있으므로, 헤더 아래에 `PASS 3 · WARN 1 · FAIL 2` 색상 집계 칩 + `Security Score`류 단일 요약("3 medium risks")을 즉시 렌더.
- 단, ProofGate의 결정적(verdict) 성격을 유지하기 위해 **점수는 "참고용 회색"으로만** 표기하고, 최종 결정은 여전히 `LIST/HOLD/DO_NOT_LIST` 스탬프가 우선.

### 3. **홀더/LP 농도(집중도) 항목을 STO 체크리스트 7번째 행으로 추가** (GoPlus `holders`/`lp_holders` 차용)
- GoPlus의 `holder_count`, `holders[].percent`(탑홀더 지분 %), `lp_holders`를 ProofGate의 `inspectToken2022Fixture`가 (선택적으로 메인넷 RPC/외부 시그널로) 수집해 체크리스트 행 `holderConcentration`을 추가.
- 탑홀더 지분 과다(예: top-10 > 30%) 시 `WARN`, 극단 시 `FAIL`로 연결 — **STO 수탁 심사에서 러그/세탁 판단의 결정적 단서**가 됨.

---

## 부록: 실측 응답·자료

- GoPlus Solana API (PYUSD `2b1kV6…24GXo`) 전문 파싱 예시: `mintable.status="1"`, `freezable.authority=2apBGMsS6ti9RyF5TwQTDswXBWskiJP2LD4cUEDqYJjk`, `transfer_hook=[]`, `transfer_hook_upgradable.status="1"`, `trusted_token=1`, `holder_count=59316`.
- GoPlus 무료 콘솔: EVM 전용(체인 탭 60+ 개 중 Solana 부재), `Enter Token Address` + `Check`.
- GoPlus DeepScan Token Self-Check: 유료 `$99`, "Checklist Output(pass/warning items)" + `Security Score 85/100` + `Conclusion: 3 medium risks`.
- Revoke.cash: `/address/{addr}` watch-only 즉시 조회, 테이블 컬럼 `Asset·Type·Approved Amount(Unlimited 강조)·Value at Risk·Approved Spender·Risk·Last Updated·Actions(Revoke)`, 헤더 `APPROVALS 33 · VALUE AT RISK $0`, 탭 `Approvals/History/Delegations/Exploits`, 멀티셀렉트 `Revoke Selected`.
- ProofGate 기준 파일: `packages/web/src/components/ProofGateConsole.tsx`, `packages/web/src/components/StoAndProgramPane.tsx`, `packages/web/src/components/WalletConnectModal.tsx`, `packages/web/src/app/api/wallet-scan/route.ts`, `packages/core/src/adapters/solana-token2022.ts`, `packages/core/src/schema.ts`.

> **SAFETY NOTE:** 본 조사에서 CAPTCHA/Turnstile 차단은 발생하지 않았으며, 어떤 CAPTCHA도 우회하지 않았다. GoPlus API는 초기 1회 `code:4029 too many requests` rate-limit을 반환했고, 재시도로 정상 응답을 획득했다.

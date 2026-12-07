# 01 · RugCheck.xyz 분석 — ProofGate v2 Web3 Security UX & API 벤치마크

> **작성자:** ProofGate v2 리서치 서브에이전트 (Agent 1/5)
> **대상:** https://rugcheck.xyz  ·  분석 일자: 2026-12-07
> **방법:** live SPA UI 시맨틱 스냅샷(ego-browser) + 공개 REST API 직접 조회(`api.rugcheck.xyz/v1`)
> **비교 기준:** ProofGate v2 (https://proofgate-busan.vercel.app, `packages/web/src/components/ProofGateConsole.tsx`)
> **안전:** CAPTCHA/Turnstile 미해결(무시). 공개 API·정적 DOM만 분석.

---

## ① 첫 화면 & 리포트 화면 UI/UX 정밀 해부

### 1-1. 랜딩 페이지 (`https://rugcheck.xyz`)

**전체 테마:** 다크 (#0a0a0a 바디 배경, #f2f2f2 기본 텍스트). 단일 강조색은 **네온 그린 `rgb(0,255,136)`** (Warn/Danger는 레드 계열로 전환).

**첫 화면(fold) 인지 부하 — 극도로 낮음 (강점):**

| 구성요소 | 실제 렌더 |
|---|---|
| 로고 | 좌측 상단 `RugCheck` 워드마크 (이미지) |
| 내비게이션 | `Home · Tokens · Token Manager(NEW) · API · About · Blog · DEX↗ · FluxRPC↗` |
| 헤더 CTA | 우측 `Join Stake! Bet Now`(스폰서) + ⚙︎ 설정 · **⌘K 검색 버튼** |
| **Hero** | 가운데 정렬, **2개 텍스트 덩어리 + 1개 검색창 + 1개 버튼이 전부** |
| Hero 제목 | `Check Solana & Fogo tokens` (한 줄, 헤딩) |
| 워드마크 보조 | `RUG` `CHECK` (그래픽 서브타이틀) |
| **검색창** | 단일 인풋 `placeholder="Token address, name, or symbol"` + ⚙︎ + 🔍 + **`CHECK` 버튼** |
| 보조 CTA | `MANAGE — Manage a token you own` (소유자 대상) |
| 하단 섹션 | `Recently Verified` 캐러셀 + `Get a token verified ↗` |

**핵심 UX 원칙:**
- **첫 화면에 단 하나의 질문이 있다 — "주소를 넣어라".** 제목, 부제, 검색창, 버튼 외 다른 장치는 없다. 인지 부하는 O(1).
- 버튼 라벨이 `CHECK`(대문자 1단어)로 압축. ProofGate의 `검사하기 / Inspect`와 대비해 더 중립적·동사적.
- ⌘K 글로벌 검색 단축키 + 보조 버튼까지 갖춘 **검색 우선(search-first) 패턴**.

### 1-2. 토큰 리포트 페이지 (`/tokens/{mint}`, PYUSD/USDC 실측)

**레이아웃:** 좌측 콘텐츠 / 우측 **고정 스티키 요약 카드** 2-컬럼(데스크톱). 모바일에서 스택.

**① 헤더(리포트 상단):**
- 토큰 아이콘 + **타이틀 `PayPal USD`** + `$1.00` 실시간 가격
- **`Token Address` → 복사 버튼 + 주소 + `⎘ Search` + `Verified ✓` + `Jupiter ✓`** (인증 배지 2종 나란히)
- 우측 액션 아이콘: 가격차트 열기 · Solscan 열기 · X 공유

**② 스코어 카드 (RugCheck Score):**
- **200×200 캔버스 라디얼 게이지** + 중앙 타이틀 단어 (`GOOD` / `DANGER` / `WARNING`)
- 컬러 시맨틱:
  - `GOOD` → 그린 `rgb(0,255,136)`
  - `DANGER` → 레드 `rgb(255,26,26)`
- 아래 **5개 탭 버튼**: `Overview ▸ · Markets ↗ · Insiders · Holders · Lockers & LP 🔒(No LP locked)` + `Trade`(No markets)
- 각 탭 우측에 **미리보기 상태 라벨**(예: `Lockers & LP — No LP locked`, `Trade — No markets`)

**③ 리스크 섹션 (`Risks`):**
- 라벨 + 위험 항목 리스트. 각 항목은 **이름 + 수치 후미** 형식:
  - `Large Amount of LP Unlocked` `100%`
  - `Single holder ownership` `92.04%`
  - `Low Liquidity` `$0.02`
- **중앙에 "No risks found"(그린)** 또는 위험 항목 나열. "How to improve this score?" 링크.

**④ 토큰 오버뷰 테이블 (`Token Overview`):**

| 필드 | PYUSD 실측값 | 비고 |
|---|---|---|
| Supply | `752M` | 축약 표기 |
| Creator | `5gUu...UPE4` | Solscan 링크 + 복사 |
| Creator Balance | `SOLD`(그린) | |
| Market Cap | `$752M` | |
| Holders | `0` | |
| Mint Authority | `DRXA...wApX` | 링크+복사 |
| Freeze Authority | `2apB...YJjk` | 링크+복사 |
| Metadata Authority | `2apB...YJjk` | |
| Transfer Fee | `0%` | |
| Max Fee | `Uncapped` | |
| **Permanent Delegate** | `2apB...YJjk` | ⚠️ RugCheck도 이 필드 노출 |
| Fee / Withheld Fee Authority | 링크 | |
| LP Locked | `0%` | |

**⑤ Recent Events 테이블:** `Timestamp · Event · New` (예: `Minted · 45M`), 페이징 화살표 버튼.

**⑥ 기타 브랜드 요소:**
- 상단 고정 "Avoid rate limits — get your RugCheck API key with a free FluxRPC account" 배너
- 좌우 **Sponsor advertisement** 컨테이너 (광고 수익화)
- 푸터: About · Tokens · Launch Tools · API · Blog · Docs · Integrations · @Rugcheckxyz on X

---

## ② 실제 네트워크 API 엔드포인트 & 응답 데이터 구조

### 2-1. 공개 엔드포인트 (무인증·rate-limit 있음)

| 엔드포인트 | 용도 | 응답 |
|---|---|---|
| `GET /v1/tokens/{mint}/report` | **토큰 전체 위험 보고서 (핵심)** | JSON (아래 스키마) |
| `GET /v1/tokens/{mint}/report/summary` | 경량 요약 (스코어만) | `{tokenProgram, tokenType, risks[], score, score_normalised, lpLockedPct}` |
| `GET /v1/leaderboard` | 커뮤니티 신고 순위 | `[{username, votes, wins, weight}]` |

> 참고: `/v1/tokens`, `/v1/stats`, `/v1/stats/new`, `/v1/stats/trending`, `/v1/openapi.json` 등은 **`{"code":"PAGE_NOT_FOUND"}`** 반환 — 목록/통계/스키마 엔드포인트는 **FluxRPC 유료 프록시로 이관**되어 공개 무료 접근이 차단됨. 무료 공개는 **단일 `report` + `report/summary` 뿐**.

### 2-2. `report` 응답 스키마 (주요 필드)

```jsonc
{
  "mint": "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo",
  "tokenProgram": "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",  // Token-2022
  "creator": "5gUu...PE4", "creatorBalance": 0,
  "token": { "mintAuthority", "supply", "decimals", "isInitialized", "freezeAuthority" },
  "token_extensions": {          // Token-2022 TLV 확장 전체
    "nonTransferable", "transferFeeConfig", "defaultAccountState",
    "permanentDelegate": { "delegate": "2apB...YJjk" },   // ← ProofGate 강점 분기
    "metadataPointer", "tokenMetadata", "mintCloseAuthority",
    "confidentialTransferMint", "transferHook", "tokenGroup", "scaledUiAmountConfig"
  },
  "tokenMeta":   { "name", "symbol", "uri", "mutable", "updateAuthority" },
  "topHolders":  [ { "address", "amount", "decimals", "pct", "uiAmount",
                     "owner", "insider": false }, ... 20 ],           // 20명
  "freezeAuthority": { "lamports", "owner", "data", "space" },        // 계정 상태까지
  "mintAuthority":   { "lamports", "owner", "data", "space" },
  "risks": [ { "name":"Low Liquidity", "value":"$1446.09",
               "description":"Low amount of liquidity in the token pool",
               "score":1553, "level":"danger" } ],                    // ← 가중점수 포함
  "score": 1554,               // 가중합 원본 (정규화 전)
  "score_normalised": 26,       // 0~100 (기준: 1=안전)
  "fileMeta": { "description", "name", "symbol", "image" },
  "lockerOwners": {}, "lockers": {}, "lockerScanStatus":"none",
  "markets": [ { "pubkey","marketType":"pump_fun_amm","mintA","mintB","mintLP",
                 "lp": { "quotePrice","basePrice","quoteUSD","baseUSD",
                         "lpLocked","lpUnlocked","lpLockedPct","lpLockedUSD" } } ],
  "totalMarketLiquidity": 0, "totalStableLiquidity": 0,
  "totalLPProviders": 0, "totalHolders": 0, "price": 0,
  "rugged": false, "tokenType": "",
  "transferFee": { "pct", "maxAmount", "authority" },
  "knownAccounts": { "addr": { "name":"Creator", "type":"CREATOR" } },
  "events": [ { "event":0, "oldValue","newValue","createdAt" } ],     // 권한 변경 이력
  "verification": { "mint","payer","name","symbol",
                    "jup_verified", "jup_strict", "validated",
                    "links": [ { "provider":"website","value":"..." } ] },
  "validation": { "validated": false },
  "graphInsidersDetected": 0, "insiderNetworks": null,
  "detectedAt": "2024-05-29T...",
  "creatorTokens": null, "launchpad": null, "deployPlatform": ""
}
```

### 2-3. 스코어 공식 & 리스크 가중치 (실측 역산)

RugCheck 스코어는 **가중 리스크 합산(weighted sum)**. `score_normalised`는 정규화. 실측 위험 항목 가중치:

| risk.name | level | weight(score) | 시멘틱 |
|---|---|---|---|
| Large Amount of LP Unlocked | danger | **11000** | 유동성 잠금 해제 |
| Top 10 holders high ownership | danger | **10502** | 상위 10명 지분 |
| Single holder ownership | danger | **9203** | 단일 보유자 독점 |
| Low Liquidity | danger | 2999 / 1553 | 유동성 부족 (케이스별) |
| High ownership | danger | 1540 | 고지분 |
| Low amount of LP Providers | warn | 500 | LP 공급자 수 |

- `score = Σ(risk.score)`. 예: `35745 = 11000+10502+9203+2999+1540+500`
- `score_normalised` 1=안전, 26(위험1), 67(위험다수) — 0~100 등급화.
- 토큰 소유권 포기(renounce) 판정은 `topHolders[0].owner == pump/freeze authority` 등에서 `insider` 플래그로 표현.

**핵심 차이점 (ProofGate 대비):**
- RugCheck `risks[]`의 `level`(danger/warn)과 `value`(사람 읽는 문자열: `$1446.09`, `92.04%`, `100%`)는 **"무엇이 왜 위험한가"**를 1줄로 요약.
- RugCheck `score`는 **가산(누적) 모델** → 여러 위험이 쌓이면 무조건 커짐(단조 증가). ProofGate는 **Fail-Closed 이진/3단계 판정(REJECT/HOLD/ALLOW)** 모델.
- RugCheck `token_extensions`는 **전체 Token-2022 TLV를 원문 그대로 반환** (PermanentDelegate 포함). ProofGate는 이를 규칙(ruleCode)로 해석해 한국어 실사고 스토리로 번역.

---

## ③ ProofGate v2 대비 비교

### 3-1. RugCheck가 ProofGate보다 **더 잘하는 점**

1. **첫 화면 인지 부하가 압도적으로 낮다.** 단일 검색창 + `CHECK` 버튼. ProofGate 홈은 hero + 3개 카드(Drift PDA/STO/지갑 스캔) + 풍부한 코리안 설명으로 **정보 밀도와 ELI5 텍스트가 더 높아** — 첫 화면에서 "무엇부터 해야 하나" 선택지가 3개로 늘어남.
2. **스코어 라디얼 게이지 + 단일 단어 등급(GOOD/DANGER).** 색-단어 이중 인코딩으로 3초 판단. ProofGate는 verdict 헤더가 `REJECT/HOLD/ALLOW` + policy 해시 + latency 등 **엔지니어 관객용** 정보가 위로 올라옴.
3. **탭 UI(Overview/Markets/Insiders/Holders/Lockers&LP)로 정보 계층 분리.** 900px 이상 뷰포트에서 한눈에 스캔. ProofGate는 단일 스크롤 플로우.
4. **`risks[]` 각 항목이 "이름 + 수치" 한 줄로 self-contained.** 예: `Single holder ownership 92.04%`. 비전문가도 위험의 *정도*를 즉시 파악.
5. **인증 배지(`Verified ✓`, `Jupiter ✓`)를 주소 바로 옆에 고정.** ProofGate는 내부 computed verdict만 있고 외부 신뢰 배지는 없음.
6. **Recent Events (권한 변경 타임라인)** — mint/freeze 권한의 이전 이력 시각화.

### 3-2. ProofGate가 **압도적으로 우위**인 점

1. **판정의 성격이 다르다 — "예측 스코어" vs "실행 전 방화벽".** RugCheck는 **사후/조회용 위험 지표**(투자 판단 보조). ProofGate는 **서명 실행 직전에 raw 바이트를 해부해 REJECT로 차단**하는 등급 차원이 다른 기능. RugCheck가 `DANGER`를 띄워도 사용자가 무시하고 서명 가능; ProofGate는 Fail-Closed 모노토닉 집행.
2. **0% LLM 환각 + 결정론적(1ms) + RFC 6962 위변조불가 증명.** RugCheck의 `score`는 **블랙박스 가중치 + 크롤러 비동기 스냅샷**으로, 근거가 코드에 공개되지 않음. ProofGate는 `policyHash`, `payloadHash`, Merkle audit path 로 **서드파티 검증 가능한 판정 감사 추적** 제공.
3. **권한 변조(Authority Mutation) 심층 분석.** ProofGate는 Squads v4 inner `update_admin`, Token-2022 `PermanentDelegate`, `MintCloseAuthority`, `SystemProgram::Assign` 등을 **규칙 코드 단위로 식별·한국어 실사고 스토리로 번역**. RugCheck는 `permanentDelegate` 주소만 표시하고 그 *의미·피해*를 해설하지 않음.
4. **지갑 스캔 + AI 에이전트 RPC 방화벽(-32002).** RugCheck에 대응 기능 없음.
5. **규제·STO 수탁 심사 프로필(busan-sto-custody), 멀티시그 정책 프로필** — 체인+도메인 문맥을 판정에 반영. RugCheck는 범용 1개 스코어.

---

## ④ ProofGate에 즉시 차용할 Top-3 UX/기능 개선안

### 개선안 1 — 홈 히어로를 "검색 우선"으로 축소 (인지 부하 ↓)
- 현재 hero 3카드(Drift/STO/지갑)를 **접기(collapse)** 하고, **단일 대형 검색창 하나만** 첫 화면에 남긴다.
- 버튼 라벨을 `검사하기/Inspect` → **`CHECK`**로 1단어 압축.
- 3카드는 "주소가 없으신가요?" 아래 **`▶ 데모 시나리오`** 아코디언으로 강등. → RugCheck의 `Recently Verified` 같은 자리.
- **효과:** 첫 화면 O(1) 인지, 데모는 2차 CTA.

### 개선안 2 — Verdict 헤더에 "등급 게이지 + 외부 인증 배지" 추가
- `VerdictPanel` 상단에 RugCheck식 **라디얼/선형 게이지 + 단일 등급 단어**(`안전/경고/차단`)를 스코어 대신 노출.
- 주소/민트 옆에 **외부 검증 배지**(`Solscan ✓`, `Jupiter strict ✓`, `Pump Verified`)를 나란히 표기 — 비전문가에게 "이 주소가 정식 등록물인가" 즉시 신뢰 신호.
- 현재 `policy: {policyHash}` 같은 엔지니어용 해시는 **아코디언 하단**으로 이동.

### 개선안 3 — `risks[]` → "이름 + 수치" 한 줄 요약 리스트 렌더링
- ProofGate의 `findings`/`authorityChanges` 출력을 RugCheck처럼 **`이름 — 수치`** 포맷으로 요약 헤더 제공:
  - 예: `PermanentDelegate — 2apB...YJjk`, `MintCloseAuthority — ACTIVE`, `LP Unlocked — 100%`
- 각 항목 클릭 시 기존 상세 한국어 실사고 스토리로 확장.
- **효과:** 3초 판단(요약) → 필요 시 심층(상세) 2단계 판독, 전문가·일반 사용자 모두 커버.

---

## 부록: 실측 데이터 로그 (요약)

- **PYUSD** `2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo`: `score=1`, `score_normalised=1`, `risks=[]`, `tokenProgram=TokenzQd...`(Token-2022), `permanentDelegate=2apB...YJjk` (활성 — ProofGate 강점 시나리오), `jup_verified=true`, `jup_strict=true`.
- **USDC** `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`: `score=1`, `tokenProgram=Tokenkeg...`(레거시 SPL), `risks=[]`, `permanentDelegate=null`, `jup_verified=true`.
- **XRP1000** `BeE2fepAq5JrovCruxGXQd5aHfbPFtk1JKS4a1M9pump` (pump.fun): `score=1554, normalised=26`, 단일 위험 `Low Liquidity $1446.09 danger(1553)`.
- **WAITING** `9x2AEiRsWNGeDgDTdmW3fCPh6GVcP3cRQUJ8mffkpump`: `score=35745, normalised=67`, 6개 위험, `DANGER` 레드, LP Unlocked 100%, Single holder 92.04%.
- **등급 컬러:** GOOD `rgb(0,255,136)`, DANGER `rgb(255,26,26)`, 본문 `#f2f2f2`, 배경 `#0a0a0a`.

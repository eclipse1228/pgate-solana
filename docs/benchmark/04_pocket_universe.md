# ProofGate v2 벤치마크 — 04. Pocket Universe (비전문가 친화 보안 UX/API 해부)

> **리서치 서브에이전트 (Agent 4/5)** · 작성일 2026-12-07
> 대상: Pocket Universe (`https://www.pocketuniverse.app`, Chrome Web Store, 공개 상품/확장 팝업 UI)
> 프레임: ProofGate v2 (`packages/web/src/components/ProofGateConsole.tsx`) 대비 "비전문가가 1초 만에 이해하는 경고 UX/카피" 벤치마크
> 방법: ego-browser 실브라우징 + 공개 문서/상품 페이지 + 확장 팝업 스크린샷 OCR + 독립 리뷰 교차검증 (CAPTCHA 미접촉, 코드 미수정 — 연구 전용)

---

## ① Pocket Universe의 비전문가 친화 경고 UI/UX & 카피라이팅 해부

Pocket Universe는 **"보안 전문가용 분석 도구"가 아니라 "서명 직전 1초가 위험한 순간"을 막는 대중 안전벨트**로 스스로를 위치시킨다. 모든 카피·비주얼이 이 한 문장의 프레이밍을 반복 강화한다.

### 1-1. 한 문장짜리 가치 제안 (Zero Jargon)

홈페이지 히어로부터 용어가 하나도 없다:

> **"Protect your Web3 assets."**
> 하위문: *"Pocket Universe is a browser extension that keeps your assets safe when you sign Web3 transactions."*

핵심은 **명사가 아니라 동사(사용자 행동의 시점)** 다. "트랜잭션 시뮬레이션", "바이트코드 디코딩", "권한(Authority) 검증" 같은 기술명사 없이 **"sign할 때"** 라는 사용자가 이미 겪는 순간에 꽂는다. ProofGate가 `$0 변화 위장 / PermanentDelegate / update_admin` 같은 **온체인 전문용어를 전면에 내세우는 것**과 정확히 대비된다.

### 1-2. 3-Bullet 신뢰 문구 (Security / Clarity / Rug Detection)

랜딩의 핵심 메시지가 고작 3개 카드로 압축된다:

| 카드 | 원문 | 비전문가 번역 구조 |
|---|---|---|
| **Security** | "We show you **clear warnings** on malicious transactions" | 행동 → 결과 (경고를 *보여준다*) |
| **Clarity** | "Understand what you're signing — **See which assets move** every time you sign" | 이해 대상 = *자산이 어떻게 움직이는지* (수량·방향) |
| **Rug Detection** | "Get warned about **serial rugpullers**" | 위협을 *사람 이름 붙여서* (러그풀러) |

특히 **"See which assets move"** 는 이 제품의 UX 철학 전체를 압축한다. 기술적 정확성(어떤 권한이 바뀌는가)이 아니라 **경제적 결과(내 돈/NFT가 어디로 가는가)** 를 화면에 그린다. ProofGate의 "actualExecutedSummary / authorityChanges"가 *권한 계정 변화*를 보여준다면, Pocket Universe는 *자산의 유출 방향과 화폐가치*를 보여준다.

### 1-3. 확장 팝업의 위계 (실제 스크린샷 OCR 기반)

Chrome Web Store에 게시된 공식 팝업 스크린샷(1280×800)을 OCR·픽셀 분석한 결과, 실제 서명 직전 팝업은 **정확히 3단계 위계**로 구성된다:

```
① 신뢰 여부 질문     — "Is it a trusted contract?" → "Interacting with Opensea" → "0x0000...E581"
② 자산 이동 표      — "Which assets are being moved?" → "Pilot #288  -1 NFT  $1603"  / "+0.088 ETH  $1603"
③ 최종 질문        — "Do you want to sign in your wallet?"
```

- **질문형 카피**: 모든 섹션 헤더가 진술이 아니라 **"여기서 멈춰서 내가 물어볼 것"** 이라는 2인칭 질문이다. "권한 변경 목록" 같은 명사형 헤더와 반대.
- **자산의 부호와 화폐가치 병기**: `-1 NFT` + `$1603` 로 "무엇이 나에게서 나가는가"를 단위개수·달러로 **동시에** 표시. 전문 용어(approval, allowance, inner instruction) 없이 "내 물건이 1개 빠진다, 값은 1603달러" 가 즉각 보인다.

### 1-4. 위험 신호의 색채 위계 (픽셀 검증)

- 팝업 배경은 **다크 테마 (`#101010`)** 로, 눈의 피로를 줄이고 "경고색이 돋보이도록" 중립을 유지.
- 악성 트랜잭션 스크린샷(shot1)에는 **상단 전면에 붉은 배너 (`#f05251`) 대역**(bbox x:116–586, y:50–709)이 배치되어 있음. 즉 **경고가 "리스트 하단 부수 정보"가 아니라 팝업 최상단의 지배적 요소**다.

- 공식 악성 경고 문구 (OCR 원문 그대로):
  > **"This signature trades away your assets to a specific wallet for nothing in return."**

  → 기술 용어가 **"trades away ... for nothing in return"** 이라는 **경제적 피해 구문**으로 치환됨. "unlimited approval" 이 아니라 "이 서명은 내 NFT를 특정 지갑에 **공짜로 넘긴다**" 고 말한다. 이것이 "**$0 변화 위장**" 을 비전문가 언어로 번역한 결정타다.

- 반면 정상/중립 트랜잭션(shot3)에는 브랜드 퍼플(`#d362fb`) 액센트만 존재하고 붉은색이 없다 → **"빨강이 보이면 무조건 멈춰라"** 라는 최소 인지 규칙이 성립하도록 색 자체가 의사결정 신호로 작동.

---

## ② "$0 변화 위장" 권한 탈취를 사람이 1초 만에 이해하게 만드는 시각 패턴

Pocket Universe는 "화면에 표시되는 서명 내용"과 "실제 실행 결과"의 괴리를 **도식/문장으로 번역**하는 데 탁월하다. 이 부분이 ProofGate의 정확히 같은 공격(예: `SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION`, `SOL_SYSTEM_ASSIGN`)과 비교했을 때 가장 큰 격차를 만드는 지점이다.

### 2-1. "지갑에 $0 로 보이지만" → "실은 내 자산이 나간다" 의 전언어화

- Pocket Universe는 **"화면 표시 금액" 이라는 속임수 자체를 문장으로 깨부순다**: `"trades away your assets ... for nothing in return"`. $0 로 보이는 화면 뒤에 실제로는 **자산(≠잔액)이 유출**된다는 것을 "nothing in return" 3단어로 요약.
- ProofGate의 카피 *"지갑 화면에는 자산 변화가 $0인 정상 멀티시그 승인처럼 보이지만, 실제 내부 바이트에는 ... update_admin ..."* 은 **정확하나 1초 이해를 넘어선다**. "내부 바이트(inner bytes)", "Borsh", "PermanentDelegate" 는 비전문가 독자에게는 첫 문장에서 이탈을 유발.

### 2-2. 자산 이동을 "부호(+/-) + 개별 자산명 + 달러" 로 도식화

- 팝업은 `-1 NFT (Pilot #288)`, `$1603` 처럼 **한 행 = 한 자산의 유출/유입** 으로 평면화한다. 사용자는 수십 개 권한·프로그램 호출 대신 **"내 NFT 하나가 나간다"** 만 남는다.
- ProofGate에는 `👀 WHAT THE UI CLAIMS` / `⚡ ACTUAL ON-CHAIN EXECUTION` 2단 비교판이 이미 있으나, 현재 이 비교는 **권한 계정 바이트 수준**(`authorityType → newAuthority`)에서 그친다. **자산(토큰/NFT) 개수·금액 단위로 번역하는 계층이 빠져 있다.**

### 2-3. "신뢰/불신" 을 색 + 단어의 단일 이진으로 수렴

- Pocket Universe의 최종 의문은 전문가적 판정이 아니라 **"서명할까요?"** 라는 단일 질문이고, 그 앞에 붉은 배너 유무가 답을 미리 결정한다. **이진(빨강 vs 없음)** 이 인지부하를 최소화.
- ProofGate는 `REJECT / HOLD / ALLOW` 의 3-신호등 + `riskScore /100` + `latencyMs` + `AI 환각 0%` 를 한 화면에 동시 표시한다. 이는 규제·기관 심사자(ProofGate의 실제 타깃)에게는 강점이지만, **일반인이 "지금 서명하면 안 되나요?" 만 알고 싶을 때는 신호가 과도하다.**

### 2-4. "사람이 1초 만에 이해" 를 만드는 3요소 요약

1. **경제적 피해 표현** — "뭐가 내게서 빠지는가 + 얼마" (부호·자산명·$).
2. **속임수 자체를 명명** — "화면엔 $0, 실제론 유출" 을 속임수로 지칭("for nothing in return").
3. **단일 이진 신호** — 빨강 하나 = 멈춤. 나머지는 중립.

---

## ③ ProofGate v2 대비 배울 점 & ProofGate만의 강점

### 3-1. ProofGate에 부족한 것 (Pocket Universe에서 배울 점)

| 축 | Pocket Universe | ProofGate v2 (현재) | 격차 |
|---|---|---|---|
| **자산 단위 표현** | `-1 NFT · $1603` | `authorityTypes → newAuthority (주소)` | ProofGate는 *권한*은 보여주나 *돈/물건*은 안 보여줌 |
| **피해 구문** | "trades away ... for nothing in return" | "update_admin 명령이 숨어 있습니다" | PU는 경제적, PG는 기술적 |
| **헤더 형식** | 전부 질문형 ("Which assets…", "Do you want to sign…") | 명사형 배지 + 판정 라벨 | PU가 시선 유도 우월 |
| **신호 이진화** | 빨강 vs 중립 | REJECT/HOLD/ALLOW + score + latency + 0 AI | PG는 보조 신호가 과다 |
| **온보딩 마찰** | "설치만, 지갑 연결/서명 불필요" 1단계 | 검사 input + 6개 시나리오 카드 | PU 진입장벽 더 낮음 (단, PG는 규제 심사 도구라 성격 상이) |

### 3-2. ProofGate만의 명확한 강점 (PU가 못 따라오는 것)

1. **온체인 실거래 바이트 + Fail-Closed 심판** — ProofGate는 시뮬레이션(추정)이 아니라 **실제 Solana Borsh 디코딩 + 거부(REJECT)까지 자동 수행**한다. PU는 "경고만" 하고 최종 서명은 지갑에 맡긴다. **ProofGate의 방어는 더 강력하고 결정적.**
2. **규제/커스터디 정책 프로파일** (`busan-sto-custody`, `institutional-multisig`, `retail-strict`) — PU는 단일 소비자 계층만 있다. ProofGate는 **부산 STO 상장 심사, 기관 멀티시그** 등 PU가 다루지 않는 시장을 선점한다.
3. **결정적 증거(Evidence) + Cryptographic Rail + Lighthouse 바이너리 가드** — "왜 거부했는지" 의 증명 가능성과 온체인 강제 차단이라는 **PU에는 없는 확장 방어층**.
4. **AI 환각 0% / 결정론적 판정** — 추론 모델 의존 없이 결정적(deterministic) 판정. PU는 자사 엔진+커버리지 보험 모델이라 판정 방식이 불투명.

> 결론: **ProofGate는 감지력과 판정의 결정성에서 압도적으로 앞서지만, 그 결과를 "비전문가가 1초에 읽는 화면"으로 번역하는 표현 계층(프레젠테이션 레이어)이 PU에 비해 미완성**이다. ProofGate의 최신 강점을 유지한 채 PU의 "번역력"만 차용하는 것이 최적 전략.

---

## ④ ProofGate에 즉시 차용할 수 있는 Top-3 UX/카피 개선안

### 개선안 1 — "자산 유출/유입 행" 을 결과 카드 상단에 삽입 (돈·물건 단위 번역)

**문제:** 현재 결과 카드는 `WHAT THE UI CLAIMS` → `ACTUAL ON-CHAIN EXECUTION` → `authorityChanges` 순인데, 비전문가는 권한 주소 문자열에서 "내 돈이 빠지는구나" 를 못 느낀다.

**제안:** `intentDiff.actualExecutedSummary` 하단에 Pocket Universe식 **"자산 이동 표"** 를 추가. `authorityChanges`/`findings` 의 권한 변경을 **"예상 자산 유출"** 로 1차 번역하여 표시:

```
⚡ 서명 시 내 자산에서 빠져나가는 것:
  ▸ (NFT)  Pilot #288      −1 개    ·  $1,603
  ▸ (ETH)  0x…E581        −0.088   ·  $1,603
```

- `zeroDeltaMasking` 이 감지되면 그 행 위에 **"화면 표시: $0  /  실제: 위 자산 유출"** 을 병렬로 붉게 강조.
- 기술 심사자는 기존 `authorityChanges` 탭을 그대로 보게 하고, **일반인은 이 자산 행만 먼저 보게** 레이어를 분리.

### 개선안 2 — REJECT 문구를 "경제적 피해 1문장" 으로 선행 (질문형 + 피해 구문)

**문제:** 현재 REJECT 헤드라인은 `"숨겨진 관리자 권한 탈취 명령 발견 ($0 변화 위장)"` 같이 **명사+기술용어**로 시작한다. PU의 결정타는 `"trades away your assets ... for nothing in return"` 같은 **한 문장 피해 서술**.

**제안:** `getHumanVerdictHeadline` 의 REJECT 분기를 **두 줄**로 재구성:

- 1줄(질문·감정): **"이 서명은 내 지갑의 자산을 공격자에게 공짜로 넘깁니다."**
- 2줄(근거·전문): 기존 `update_admin / PermanentDelegate` 기술 명명은 축약해 하단 증거 탭으로.

예시 REJECT 헤드라인 교체:
> ~~"숨겨진 관리자 권한 탈취 명령 발견 ($0 변화 위장)"~~
> → **"화면엔 $0 이지만, 서명하면 금고·프로토콜 관리 권한이 공격자에게 넘어갑니다."**

이 한 문장이 PU의 "for nothing in return" 과 동등한 **1초 이해**를 제공하면서 ProofGate의 결정적(결정론적) 판정은 그대로 유지된다.

### 개선안 3 — "빨강 하나 = 멈춤" 이진화 + 온보딩 마찰 제거

**문제 A (신호 과다):** REJECT 카드가 `배지 + 라벨 + riskScore/100 + latencyMs + AI 환각 0% + Solscan 링크` 를 동시에 띄워 초점이 분산.

**제안:** REJECT 시 **시각 우선순위를 단일 붉은 배너로 통합**하고, `riskScore`·`latencyMs`·`AI 환각 0%` 는 접이식 "전문가 보기" 로 숨긴다. 일반인에게는 **"빨간 배너 + 서명 금지 + 한 줄 피해 문장"** 만 남긴다. (기관 심사자용 `HOLD` 는 현행 3-신호등 유지.)

**문제 B (진입 마찰):** 홈 화면의 input + 6개 시나리오 카드 구성은 PU의 "설치 한 번, 서명 불필요" 대비 진입 정보량이 많다.

**제안:** PU식 **"클릭 한 번 체험" 카드(현재 이미 존재)를 최상단에 두고**, 숨은 실거래 시나리오(`Drift $285M`)를 "이 지갑에 서명하면 무슨 일이 벌어졌을지 1초로 보기" 형태의 **질문형 CTA** 로 재표현. input 검사는 2차 행동으로 하강시킨다.

---

## 부록 — 수집 근거 (Evidence Log)

| # | 출처 | 핵심 캡처 내용 |
|---|---|---|
| 1 | `https://www.pocketuniverse.app` (홈) | "Protect your Web3 assets" / "See which assets move every time you sign" / 3-Bullet (Security·Clarity·Rug Detection) / 200K+ 유저 사회적 증거(testimonial 8개) |
| 2 | `https://www.pocketuniverse.app/coverage` | 커버리지 $30K 자격·제외조건 / "You're covered…" 배지 / fee 표시 / 지갑 연결 불필요·자산 이동 불가 FAQ |
| 3 | Chrome Web Store (`gacgndbocaddlemdiaadajmlggabdeod`) | 한줄 요약 "See what you're signing / Get clear warnings" / 버전 2.46.0 / 10만 사용자 |
| 4 | 공식 팝업 스크린샷 OCR (shot1/3/4) | **"This signature trades away your assets to a specific wallet for nothing in return"** / "Is it a trusted contract?" / "Which assets are being moved?" "-1 NFT $1603 / +0.088" / "Do you want to sign in your wallet?" |
| 5 | 픽셀 분석 | 다크 `#101010` 배경 + 악성 시 붉은 `#f05251` 대역(상단 지배) + 브랜드 퍼플 `#d362fb` |
| 6 | digioffly.com Pocket Universe Review 2026 | "dark popup surfaces … lists assets expected to leave or arrive, and provides a conspicuous warning" / unlimited approval 휴리스틱 / coverage 조건부 |
| 7 | ProofGate 소스 (`ProofGateConsole.tsx`) | `translateFinding` 韓 카피 / `verdictMeta` (REJECT·HOLD·ALLOW 3색) / `WHAT THE UI CLAIMS` vs `ACTUAL ON-CHAIN EXECUTION` / `authorityChanges` 표시 |

*본 문서는 연구 전용. `packages/` 코드는 수정하지 않음. CAPTCHA/Turnstile 미접촉.*

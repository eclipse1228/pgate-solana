# VirusTotal 벤치마크 — ProofGate v2 UX·API 교훈 분석

> 연구 에이전트(Agent 2/5) · 대상 `https://www.virustotal.com` (ego-browser 실측)
> 작성일 2026-12-07 · 비교 기준 `packages/web/src/components/ProofGateConsole.tsx`

---

## ① 0초 진입 화면 & 결과 화면 정보 위계(IA) 해부

### 1-1. 0초 진입 화면(랜딩)

**실측 URL 흐름:** 루트 `/` 는 즉시 **`/gui/home/upload`** 로 리다이렉트된다. 즉 VirusTotal의 "0초 진입 화면"은 **파일 업로드(FILE) 탭이 기본 선택된** 상태다. 즉 앱을 열자마자 "검색/업로드"라는 단일 액션으로 직행한다.

**실측 지오메트리 (뷰포트 1680×1010, `ego-browser` px 측정):**

| 요소 | top | left | width | height | 비고 |
|---|---:|---:|---:|---:|---|
| 상단 기능 헤더 (Search/Upload/Notification/Sign-in) | 0 | — | — | ~60 | 좌측 로고+검색, 우측 인증 |
| Hero 문구 | ~92 | 중앙 | — | — | "Analyse suspicious files, domains, IPs and URLs…" |
| **FILE / URL / SEARCH 탭** | **319** | 483 / 698 / 914 | **216 각각** | 50 | 3개 탭 가로 중앙 정렬 |
| "Choose file" 버튼 | 512 | 757(중앙) | 150 | 37 | 흰색 주 CTA |
| ToS / Privacy / Learn more | 592–628 | 중앙 | — | 15 | 작은 회색 링크 |
| API 자동화 안내 | 713 | 중앙 | — | 18 | "Check our API" |
| Footer (5열) | 840+ | 298/534/771/1007/1244 | — | — | Our product/Community/Tools/Premium/Documentation |

**IA 핵심 발견:**
1. **영역 3단 분리**: ① 얇은 기능 헤더(검색+업로드+인증) / ② 중앙 Hero(탭 전환기 + 단일 CTA) / ③ 저밀도 Footer. Hero가 전체 화면에서 **약 60~70% 여백(whitespace)** 을 확보 — 배경색 `rgb(22,22,37)`(다크 네이비) 위에 요소가 듬성듬성 놓인다.
2. **검색이 "탭"으로 모듈화**: FILE/URL/SEARCH 각각이 같은 자리에 교체되는 단일 입력 모드. 기본 FILE이 이미 선택돼 있어 **카테고리 선택 단계 없이 바로 액션**으로 직행한다.
3. **제로 클러터**: 랜딩에 배너·요금제·고객 로고·소셜 증명이 전혀 없다. 보조 정보(ToS, API, 커뮤니티)는 모두 12~15px 회색 텍스트로 하단에 수축.

### 1-2. 결과(리포트) 화면 IA — "점수 링 + 요약 배너 + 클린 탭"

**실측 구조 (파일 리포트, EICAR `275a021b…651fd0f` 사례):**

```
[좌측 고정 점수 컬럼]              [우측 콘텐츠]
  점수 "64" (대형, top=128)          요약 배너: "File distributed by OffSec Services Limited"
  "/ 66" (top=163)                   [Reanalyze] [Similar] [More]
  "Community Score" (top=213)         엔티티 식별자(SHA-256 해시, 68 B)
  [Vote up][Vote down]                태그 칩(powershell, known-distributor, …)
                                      ▾ 탭: DETECTION | DETAILS | RELATIONS | BEHAVIOR | COMMUNITY
```

실측 확인된 파일 리포트 탭 구성(5개): `DETECTION / DETAILS / RELATIONS / BEHAVIOR / COMMUNITY 30 +`. 도메인 리포트는 `DETECTION / DETAILS / RELATIONS / COMMUNITY 7.7 K`(4개).

**IA 계층 3단계 (progressive disclosure):**
1. **최상단 = 단일 색상·단일 숫자 점수 링**: "64 / 66" 한 줄(도메인은 "0 / 92"). 색(빨강=악성 / 초록=무해 / 노랑=미상)만으로 0.2초 내 판정이 읽힌다. 분모는 "전체 엔진 수"라서 맥락이 즉시 납득된다.
2. **요약 배너(1문장)**: "File distributed by…" / "At least N detected files communicating with this domain" — 비기술자도 읽는 한 줄 결론.
3. **클린 탭 베드**: 각 탭은 URL 라우팅(`/gui/file/<hash>/behavior` 등)으로 **딥링크 가능**하고, COMMUNITY는 인라인 카운트 "30 +"로 활성도가 확인된다.

> **핵심 설계 철학**: "결론은 0.2초에, 근거는 탭을 여는 만큼 깊게." 비기술 사용자는 점수 링+배너만 보고도 충분하고, 전문가는 탭을 파고들어 원본 데이터(해시, DNS, MITRE ATT&CK, 그래프)까지 접근한다.

---

## ② 네트워크 로딩·진행률·그래프/해시 점진적 공개 패턴

### 2-1. 병렬 마이크로서비스 Fetch 패턴 (실측)

`ego-browser`로 `http-equiv`/PerformanceResourceTiming을 후킹해 `/gui/domain/example.com` 로딩 시 실제 발생한 네트워크 요청을 캡처했다:

```
/ui/domains/example.com                     ← 엔티티 기본 정보(점수 링+배너) 먼저
/ui/domains/example.com/communicating_files
/ui/domains/example.com/historical_whois
/ui/domains/example.com/historical_ssl_certificates
/ui/domains/example.com/referrer_files
/ui/domains/example.com/resolutions
/ui/domains/example.com/subdomains
/ui/domains/example.com/siblings
/ui/domains/example.com/parent
/ui/domains/example.com/graphs              ← 그래프는 전용 엔드포인트
/ui/domains/example.com/votes
/ui/domains/example.com/comments
/ui/ip_addresses/104.20.23.154              ← 관계 IP는 별도 엔티티로 lazy fetch
/ui/me  /  /ui/user_notifications  /  /ui/cookie_disclaimer
```

**패턴의 핵심:**
1. **모놀리식 페이로드가 아니라 1섹션 = 1 REST 엔드포인트.** 각 위젯/탭 데이터가 독립적으로 로드되어, **"점수 링+배너"는 먼저 그려지고, 관계/그래프/커뮤니티 데이터는 뒤이어 스트리밍**된다. 사용자는 "완전 로딩"을 기다리지 않아도 결론을 볼 수 있다.
2. **탭 = 라우팅 + lazy fetch.** DETECTION 탭만 보는 사용자는 DETAILS/RELATIONS/BEHAVIOR 데이터를 요청하지 않는다. 관계 엔티티(IP, 파일)는 해당 탭을 열 때 `communication_files`/`resolutions` 등이 추가로 fetch된다.
3. **점수 링(요약) 우선 로딩**: `/ui/domains/<d>`(엔티티 기본)가 가장 먼저, 관계·그래프는 지연 — 즉 "0.2초 결론"을 네트워크 레벨에서 보장한다.

### 2-2. 진행률(폴링) UX

- **Reanalyze(재분석)** 는 버튼 클릭 시 스캔 큐에 넣고, 완료 시까지 리포트가 자동 갱신된다. (Reanalyze는 로그인 필요 — 실측상 비로그인은 트리거 불가를 정직히 기록)
- 파일 업로드 시 upload → analysis 큐에 진입하며, 해시가 이미 알려진 경우 **즉시 기존 리포트**를 보여주고(캐시), 미지의 경우 "스캔 대기 중" 상태에서 폴링으로 갱신된다.
- ProofGate와 달리 **명시적 % 진행률 바 없이 "결론 우선 + 근거 스트리밍"** 방식이다. 로딩 스피너보다 "이미 준비된 부분부터 보여주기"를 택한다.

### 2-3. 그래프/해시의 "무서움 줄이기"

- **SHA-256 해시(64자 hex)는 점수 링 아래 엔티티 식별자로 그대로 노출**되지만, 복사 버튼과 68 B 크기 등 인간적 요약("68 B", "8 minutes ago", 타이틀 `eicar.com-27245`)이 병기되어 원본을 직접 읽을 필요가 없게 만든다.
- **그래프는 Relations 탭 뒤로 숨겨짐**: 번들 그래프는 전용 `/ui/…/graphs` 엔드포인트가 있고, UI상 노드-링크 그래프는 Relations(파일: "Contacted Domains (30)" 등) 하위에 배치된다. 비기술 사용자는 그래프 탭을 아예 열지 않아도 된다.
- **BEHAVIOR 탭(파일 전용)**: MITRE ATT&CK 기법 강도(0/5/1…)를 표로 `CAPE Linux`, `CAPE Sandbox`, `Lastline` 등 샌드박스별로 요약하고, "Display grouped sandbox reports" 토글로 축약/펼침을 제어. 기술적 세부는 전부 이 탭 뒤로 격리되어 있다.

---

## ③ ProofGate v2 (`ProofGateConsole.tsx`)와 비교 — 배워야 할 점 & 차이점

### 3-1. 현재 ProofGate가 이미 잘 하는 것 (VirusTotal과 동일/유사)
| VirusTotal 패턴 | ProofGate 구현 상태 | 판정 |
|---|---|---|
| 중앙 단일 검색바 (hero) | `Single Hero Search Bar` (line ~601) | ✅ 유사 |
| 결과 탭 베드 | `Tabs.Root` 3탭(① 쉬운 요약 / ② 권한 그래프 / ③ 위변조 증명) | ✅ 유사 |
| 점수 카드 (traffic-light) | `GIANT TRAFFIC-LIGHT VERDICT CARD` (REJECT/HOLD/ALLOW + riskScore /100) | ✅ 오히려 진보됨 |
| 0초 랜딩 클러터 제로 | "STEP 1: CALM 0-SECOND HOME VIEW" (주석에서 VT·RugCheck 명시) | ✅ 의도 일치 |
| 원클릭 데모 카드 | 3개 원클릭 시나리오(Drift/STO/PYUSD) | ✅ VT에는 없는 차별점 |

### 3-2. VirusTotal에서 ProofGate가 배워야 할 3가지 격차

1. **"결론 우선 + 근거 스트리밍" 네트워크 모델 부재.** ProofGate는 하나의 `POST /api/inspect`(또는 `/api/wallet-scan`)로 **모놀리식 응답(verdict+evidencePack+serverPubKeys)을 한 번에** 받은 뒤 `setView('result')`로 전환한다. 로딩 중에는 `Loader2` 스피너 + `loadingLabel`만 노출된다. 즉 **네트워크 대기 구간 동안 사용자에게 아무 결론도 보이지 않는 반면**, VT는 점수 링이 먼저 뜨고 관계 데이터가 뒤따라온다. ProofGate의 1ms 급 온체인 판정은 사실상 즉답이라 문제가 크지 않지만, 월렛 스캔(여러 RPC 왕복) 같이 느린 경로에는 "점수 먼저" 분리가 효과적일 것.

2. **딥링크 가능한 탭 라우팅 부재.** VT는 각 탭이 URL(`/gui/file/<hash>/behavior`)이다 — 새로고침·공유·브라우저 뒤로가기가 탭 단위로 동작한다. ProofGate는 `useState<ResultTab>` 인메모리 상태라 **URL에서 결과/탭을 복원할 수 없고, 공유·북마크가 불가능**하다. (단, ProofGate는 해시가 아닌 멀티시그 PDA/민트가 입력이라 URL 복원의 복잡도가 다르긴 하다.)

3. **"점수 링"의 시각적 단일화.** VT의 점수 링은 **단일 숫자(64)+색상+분모(66)** 삼요소로 0.2초 판정을 만든다. ProofGate는 `riskScore / 100`을 우측 상자에 크게(`text-3xl`) 보여주면서, 그 옆에 `verdictMeta.label` 배지·`latencyMs`·`Solscan` 링크·2열 표(WHAT THE UI CLAIMS / ACTUAL) 등 **동시에 6~7개 시각 요소를 나열**한다. 정보는 풍부하지만 VT 대비 "0.2초 결론"의 순도가 낮다 — 초록/빨강 판정이 점수·배지·카드색·2열 표에 분산되어 있다.

### 3-3. ProofGate가 VT보다 우위인 점 (오히려 지켜야 할 차별점)
- **의도 불일치 비교(WHAT UI CLAIMS vs ACTUAL EXECUTION)** 는 VT에 없는 Web3 특유의 강점.
- **위변조 증명(RFC 6962)** 탭은 VT의 Community 투표보다 강한 신뢰 장치.
- **AI 에이전트 방화벽 / Lighthouse 온체인 가드**는 Web3 보안에서 VT의 "감지만 하고 차단은 안 함" 한계를 넘는 차별점.

---

## ④ ProofGate에 즉시 차용할 수 있는 Top-3 UX 개선안

### 개선안 1 — "점수 링 우선 드로우" (0.2초 결론 순도 강화)
현재 `GIANT TRAFFIC-LIGHT VERDICT CARD`의 헤더를 **단일 색상 점수 링**으로 재구성한다.
- **Do:** 최상단에 묵직한 원형/대형 숫자 하나(`92` 또는 `RISK SCORE`)를 `verdictMeta.scoreCls` 색으로 크게 렌더하고, 그 아래 "위험도 92/100 · REJECT" 한 줄을 둔다.
- 기존 배지·latency·Solscan·2열 표는 점수 링 "아래로" 밀어내어, 첫 시각 노출을 **색+숫자 하나**로 압축한다.
- 기대 효과: 지갑 서명 직전 1초 내 판단이 필요한 사용자(재판관/심사역)의 인지 부하를 VT 수준으로 낮춘다. 코드 변경은 `verdictMeta` 렌더부(약 line 912~955) 국소 수정으로 가능.

### 개선안 2 — "결론 우선 + 근거 스트리밍" 로딩 분리
느린 경로(월렛 스캔 `runWalletScan`, IDL 대량 감사)에 **판정을 먼저, 증거를 나중에** 노출한다.
- **Do:** `runOmni`/`runWalletScan`의 API 응답에서 `verdict`가 오는 즉시 `setVerdict`+`setView('result')`를 먼저 호출해 점수 링을 그리고, `evidencePack`/`serverPubKeys`/그래프 데이터는 `setResultTab` 진입 시 lazy fetch(or 후속 응답)로 채운다. 현재처럼 `loading` 상태에서 전체를 막지 않는다.
- 개별 API로 분리한다면 `/api/inspect-summary`(판정 먼저) → `/api/inspect-evidence`(증거) 2단계로 나눠 VT의 병렬 마이크로서비스 모델을 모방.
- 기대 효과: JS 번들만으로도 비슷한 방식이지만, 실제 네트워크 왕복이 많은 지갑 스캔에서 "결론 대기" 체감 지연을 제거.

### 개선안 3 — 결과/탭 Deep-Link (URL 라우팅)
결과 탭을 URL search param(`?tab=graph` / `?tab=proof`)으로 동기화해 공유·새로고침 복원을 지원한다.
- **Do:** `useState<ResultTab>`를 `useSearchParams`(Next.js) 기반으로 교체하고, `setResultTab` 시 `router.replace(..., {scroll:false})`로 `?tab=`을 갱신한다. 마운트 시 `?tab=`을 읽어 초기 탭을 복원. `<Tabs.Root value>`는 그대로 유지.
- 선택적으로 스캔 대상(멀티시그 PDA/민트 주소)을 `?q=<mint>`로 URL에 남겨 "결과 화면 공유"가 가능하게 한다. (단, 입력이 민트·PDA·Solscan URL·IDL 등 다형적이라 파서 필요 — 민트/주소/서명 케이스만 우선 지원)
- 기대 효과: 심사역·거래소가 특정 주소의 판정 탭을 팀에 공유하거나, 데모/피치에서 특정 결과 탭으로 직행 진입할 수 있다.

---

## 부록 — 검증 정직성 (Safety Rule 준수)
- **CAPTCHA/Turnstile 미우회**: Reanalyze 및 일부 로그인 격리 기능은 비로그인 상태에서 트리거 불가로 확인됐으며, 어떤 보안문도 시도·우회하지 않았다. 해당 부분은 공개 UI/DOM/네트워크 관찰만으로 기록했다.
- 실측 대상: `virustotal.com` 랜딩, 도메인 리포트(google.com/example.com), 파일 리포트(EICAR `275a021b…651fd0f`)의 DETECTION/DETAILS/RELATIONS/BEHAVIOR 탭.
- 네트워크 패턴은 PerformanceResourceTiming 및 fetch/XHR 후킹으로 캡처 (실측 23개 `/ui/` 요청).


# 부산 블록체인 해커톤 2026 — 제출 폼 복붙용 초안

- **마감:** 2026년 12월 9일(수) 18:00
- **트랙:** `Secure the Chain`
- **참가 형태:** `개인`
- **데모데이 참석 확인:** `참석` (2026년 12월 15일 화요일 14:00~17:00, 부산 BIFC II 22층)

---

## 1. 프로젝트 명
`ProofGate`

## 2. 프로젝트 소개 (구글 폼 입력용)
> **ProofGate — 멀티체인 서명 직전 Fail-Closed 통제 & 제3자 독립 검증 증거팩 게이트**
>
> 2025~2026년 18억 달러 이상의 초대형 블록체인 사고(Bybit Safe UI 변조 $1.46B, Drift Durable Nonce $285M, Cetus Move 비트시프트 $223M, SwissBorg/Kiln API 권한 변조 $41.5M, SlowMist Assign $3M+, Token-2022 PermanentDelegate 위장 포기)는 스마트컨트랙트 버그가 아니라 **"지갑 프리뷰가 '$0 변화(안전)' 또는 'Mint/Freeze 포기(초록불)'라고 속인 상태에서 서명 직후 제어권을 탈취한 사고"**였습니다.
>
> **ProofGate**는 HSM/MPC·지갑 앞단에 붙는 **Non-Custodial(키 미보관) · 오프라인 결정론적(LLM 호출 0회) · Fail-Closed 사전 통제 게이트**입니다.
>
> 1. **Solana First + Multi-Chain 단일 정규화 엔진:** Solana(Legacy/v0 ALT Fail-Closed, System::Assign, SPL/Token-2022 SetAuthority 0–16, Stake Authorize 4종, BPF v3/v4, Durable Nonce, Token-2022 TLV + 2nd-hop BPF Hook 검사), EVM(Safe execTransaction CALL/DELEGATECALL 및 MultiSend 재귀 언패킹, EIP-712 SafeTx/Permit2, EIP-7702), Sui/Move(Cetus형 시프트 마스크, Cap 이전), AI Agent(SKILL/MCP 키 경계, x402 바이트 대조)를 단일 스키마로 통제합니다.
> 2. **실제 SVM 실증 & 메인넷 라이브 RPC 검증:** 인프로세스 Solana VM(`LiteSVM v1.6.3`)에서 `SystemProgram::Assign` 영구 잠김과 부산 STO Token-2022 `PermanentDelegate` 무서명 소각(1,000,000 STO → 0 STO)을 재현·차단하며, 라이브 웹 콘솔에서 실제 솔라나 메인넷 PYUSD·USDC 민트 TLV를 실시간 검증합니다.
> 3. **제3자 독립 검증 Zero-Trust Evidence Pack:** 거절(REJECT)·보류(HOLD)·승인(ALLOW) 전 건을 `seq + prevHash + payloadHash + policyHash + verdictDigest`로 묶어 도메인 분리 Ed25519 서명합니다. 운영자 DB가 해킹되어 거절 기록 삭제·판정 반전·위조 키 재서명·카운터 조작·타임스탬프 롤백이 발생해도 브라우저/CLI 오프라인 검증기가 7종 변조 공격을 100% 적발합니다.
> 4. **검증된 성능 & 라이선스 클린 오픈소스:** 데모 프리셋과 완전 분리된 **53개 독립 적대적 홀드아웃 벤치마크에서 TPR 100%, FPR 0%, p50 0.125ms(LLM 0회)**를 기록했으며, AGPL/GPL을 배제한 100% MIT/Apache-2.0/CC0 스택으로 부산 STO 발행(BIFC 시험검증실/TTA 연계)과 글로벌 기관 커스터디 온프레미스 도입에 즉시 적합합니다.

## 3. 라이브 데모 URL
`https://proofgate-busan.vercel.app`

## 4. 프로젝트 소개서 (발표 장표 PDF)
- 파일 경로: `/Users/qts/solana-busna/docs/ProofGate_Busan_2026_Pitch_Deck.pdf` (12장, 16:9 와이드스크린, 1.8MB)

## 5. 공개 GitHub Repo 생성 & 푸시 명령 (사용자 직접 실행)
```bash
cd /Users/qts/solana-busna
gh repo create proofgate-busan --public --source=. --remote=origin --push
```
*(푸시 후 출력되는 `https://github.com/eclipse1228/proofgate-busan` URL을 구글 폼에 입력)*

## 6. 영상 촬영 가이드
- **3분 이내 데모 영상 / 피칭 영상 대본:** `/Users/qts/solana-busna/docs/DEMO_VIDEO_SCRIPT.md`
- YouTube에 `'일부 공개(Unlisted)'`로 업로드 후 두 링크를 구글 폼에 붙여넣으면 제출 완료!

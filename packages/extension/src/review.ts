/** Pre-sign review window: renders the ProofGate verdict and returns the user's decision. */
import type { AssetDelta, NormalizedVerdict, ThreatFinding } from '@proofgate/core';
import { $, h, short } from './dom';
import {
  MSG_DECISION,
  MSG_PING,
  WEB_CONSOLE_URL,
  formatUsdCompactSafe,
  reviewKey,
  type DecisionMessage,
  type ReviewRecord,
} from './shared';

const id = new URLSearchParams(location.search).get('id') ?? '';
let current: ReviewRecord | null = null;
let decided = false;

const VERDICT_UI = {
  REJECT: { cls: 'reject', icon: '⛔', ko: (s: number) => `즉시 차단 권장 (${s}/100)`, en: 'Block immediately' },
  HOLD: { cls: 'hold', icon: '⚠️', ko: (s: number) => `검토 필요 (${s}/100)`, en: 'Review required' },
  ALLOW: { cls: 'allow', icon: '✅', ko: () => '안전 통과', en: 'Policy passed' },
} as const;

const PROFILE_KO: Record<string, string> = {
  'retail-strict': '개인 지갑 엄격 모드',
  'institutional-multisig': '기관 멀티시그',
  'ai-agent-x402': 'AI 에이전트 · x402',
};

const HIDDEN_AUTHORITY_RULES =
  /ASSIGN|SET_AUTHORITY|AUTHORIZE|SQUADS|ADMIN_MUTATION|DURABLE_NONCE|CLOSE_TO_STRANGER|PERMANENT_DELEGATE|ALLOCATE|DELEGATE|APPROVE/;

const RULE_KO: Record<string, { title: string; summary?: string }> = {
  SOL_USD_OUTFLOW_LIMIT_EXCEEDED: {
    title: '예상 USD 유출 한도 초과',
    summary: '실시간/기준 시세 기준 예상 달러 손실액이 정책 상한을 초과합니다.',
  },
  SOL_UNPRICED_LEGACY_TRANSFER: {
    title: '구형 토큰 전송(opcode 3) — 시세 미검증 보류',
    summary: '토큰 민트 정보가 생략된 구형 전송으로, 달러 손실액을 사전 확인할 수 없습니다.',
  },
  SOL_OFFCHAIN_SERIALIZED_TX_SMUGGLE: {
    title: '메시지 서명에 트랜잭션 바이트 은닉 탐지',
    summary: '일반 메시지로 위장한 직렬화 솔라나 트랜잭션입니다. 서명 시 자산이 탈취됩니다.',
  },
  SOL_BATCH_CUMULATIVE_LIMIT_EXCEEDED: {
    title: '배치 분할 스윕 누적 한도 초과',
    summary: 'signAllTransactions 배치에 분할된 누적 SOL/USD/토큰 유출량이 정책 상한을 초과합니다.',
  },
  SOL_SIWS_DOMAIN_MISMATCH: {
    title: 'SIWS 로그인 도메인 불일치 (피싱 위조)',
    summary: '서명 메시지가 주장하는 도메인이 현재 접속 중인 사이트 도메인과 다릅니다.',
  },
  SOL_OFFCHAIN_BLIND_MESSAGE: {
    title: '블라인드 바이너리 / 피싱 유도 메시지 감지',
    summary: '비-UTF8 바이너리 데이터 또는 시드 구문·개인키·무제한 승인·에어드롭 피싱 패턴이 감지되었습니다.',
  },
  SOL_T22_CONFIDENTIAL_TRANSFER: {
    title: 'Token-2022 기밀 전송 (암호화 금액 검증 불가)',
    summary: '영지식 암호화로 전송 금액이 가려져 정적 한도 검증이 불가능합니다.',
  },
  SOL_NFT_OUTBOUND_TRANSFER: {
    title: 'NFT / 고유 자산 외부 전송 감지',
    summary: '소수점 0자리 고유 자산(1개) 외부 전송이 포함되어 명시적 확인이 필요합니다.',
  },
  SOL_PHISHING_ORIGIN_DOMAIN: {
    title: '알려진 피싱 도메인 차단',
  },
  SOL_SYSTEM_ASSIGN: {
    title: '지갑 소유권 은닉 탈취 (SystemProgram::Assign)',
  },
  SOL_SPL_SET_AUTHORITY: {
    title: '토큰 계정 권한 이전 (SetAuthority)',
  },
  SOL_MULTI_TOKEN_SWEEP_DRAIN: {
    title: '다중 토큰 일괄 스윕 드레인 감지',
  },
  SOL_DECEPTIVE_DRAIN_INTENT: {
    title: 'UI 문구와 실제 자산 유출 불일치',
  },
  SOL_BPF_SETAUTHORITY: {
    title: '프로그램 업그레이드 권한 탈취',
  },
  SOL_UNVERIFIED_PAYLOAD: {
    title: '직렬화 불가 페이로드 (Fail-Closed 차단)',
  },
};

async function loadRecord(): Promise<ReviewRecord | null> {
  try {
    const res = (await chrome.runtime.sendMessage({ type: 'PROOFGATE_GET_REVIEW', id })) as { record?: ReviewRecord | null };
    if (res?.record) return res.record;
  } catch {
    /* fall back to session storage */
  }
  try {
    const got = await chrome.storage.session.get(reviewKey(id));
    return (got[reviewKey(id)] as ReviewRecord) ?? null;
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------------------------------------
function heroCard(r: ReviewRecord): HTMLElement {
  const v = r.verdict;
  const ui = VERDICT_UI[v.verdict];
  return h(
    'section',
    { class: `hero ${ui.cls}`, id: 'verdict-hero', 'data-verdict': v.verdict },
    h(
      'div',
      { class: 'badge' },
      h('span', { class: 'icon' }, ui.icon),
      h('div', {}, h('div', { class: 'label', id: 'verdict-label' }, ui.ko(v.riskScore)), h('div', { class: 'en' }, ui.en)),
      h('span', { class: 'score' }, `${v.riskScore}/100`)
    ),
    h('div', { class: 'headline' }, v.headline),
    h('div', { class: 'reason' }, v.oneLineReason),
    h(
      'div',
      { class: 'meta' },
      h('span', { class: 'chip mono' }, `offline ${r.engineLatencyMs.toFixed(2)} ms`),
      h('span', { class: 'chip' }, `정책 ${PROFILE_KO[r.profileId] ?? r.profileId}`),
      h('span', { class: 'chip' }, 'LLM 미사용 · 결정론적'),
      r.txCount > 1 ? h('span', { class: 'chip' }, `트랜잭션 ${r.txCount}건`) : null
    )
  );
}

function originCard(r: ReviewRecord): HTMLElement {
  const phishing = r.phishing.suspicious;
  return h(
    'section',
    { class: 'card', id: 'origin-card' },
    h('h3', {}, '요청 사이트', h('span', { class: 'en' }, 'Requesting site')),
    h(
      'dl',
      { class: 'kv' },
      h('dt', {}, '출처 Origin'),
      h('dd', { class: 'mono', id: 'origin-value' }, r.origin),
      h('dt', {}, '피싱 검사'),
      h(
        'dd',
        {},
        phishing
          ? h('span', { class: 'pill bad', id: 'phishing-flag' }, '🎣 피싱 도메인 의심')
          : h('span', { class: 'pill ok', id: 'phishing-flag' }, '알려진 피싱 목록 없음'),
        phishing && r.phishing.reason ? h('div', { class: 'en' }, r.phishing.reason) : null
      ),
      h('dt', {}, '페이지 제목'),
      h('dd', {}, r.pageTitle || '—'),
      h('dt', {}, '호출 메서드'),
      h('dd', { class: 'mono' }, `${r.method} · ${r.transport}`)
    )
  );
}

function deltaRow(d: AssetDelta): HTMLElement {
  const baseAmt = d.direction === 'UNLIMITED_EXPOSURE' ? `무제한 노출 ${d.delta}` : d.delta;
  const amtText =
    d.usdValue !== undefined && d.usdValue > 0 && !baseAmt.includes('$')
      ? `${baseAmt} (~${formatUsdCompactSafe(d.usdValue)})`
      : baseAmt;
  return h(
    'div',
    { class: 'delta-row' },
    h('span', { class: 'amt' }, amtText),
    h('span', { class: 'asset' }, `${d.symbol} · ${d.asset}`),
    d.hiddenRisk ? h('span', { class: 'hidden-risk' }, `⚠ ${d.hiddenRisk}`) : null
  );
}

function messageCard(r: ReviewRecord): HTMLElement | null {
  const m = r.offchainMessage;
  if (!m) return null;
  const isSiws = m.kind === 'signIn';
  return h(
    'section',
    { class: 'card', id: 'message-card' },
    h(
      'h3',
      {},
      isSiws ? '🔑 SIWS 로그인 메시지 원문' : '✉️ 서명 요청 메시지 원문',
      h('span', { class: 'en' }, isSiws ? 'Sign-In With Solana' : 'Off-chain message'),
      h('span', { class: 'count' }, `${m.byteLength} B`)
    ),
    h(
      'dl',
      { class: 'kv', style: 'margin-bottom:8px' },
      h('dt', {}, '요청 도메인'),
      h('dd', { class: 'mono', id: 'msg-actual-host' }, m.actualHostname),
      m.claimedDomain
        ? [
            h('dt', {}, '주장 도메인'),
            h(
              'dd',
              {},
              h('span', { class: 'mono', id: 'msg-claimed-domain' }, m.claimedDomain),
              ' ',
              m.domainMismatch
                ? h('span', { class: 'pill bad', id: 'siws-mismatch-flag' }, '도메인 불일치')
                : h('span', { class: 'pill ok', id: 'siws-mismatch-flag' }, '도메인 일치')
            ),
          ]
        : null,
      h('dt', {}, '인코딩'),
      h(
        'dd',
        {},
        m.isValidUtf8
          ? h('span', { class: 'pill ok' }, 'UTF-8 평문')
          : h('span', { class: 'pill bad' }, '비-UTF8 바이너리 (블라인드)')
      )
    ),
    h(
      'pre',
      { class: `msg-pre ${m.isValidUtf8 ? '' : 'binary'}`, id: 'message-text' },
      m.isValidUtf8 ? (m.utf8Text ?? '') : (m.hexPreview ?? '(읽을 수 없는 바이너리 페이로드)')
    )
  );
}

function deltasCard(r: ReviewRecord): HTMLElement {
  const v = r.verdict;
  const usdOutflow = v.estimatedUsdOutflow ?? 0;
  const usdFormatted = r.estimatedUsdOutflowFormatted ?? formatUsdCompactSafe(usdOutflow);
  const lose = v.assetDeltas.filter((d) => d.direction === 'OUT' || d.direction === 'UNLIMITED_EXPOSURE' || (d.direction === 'UNCHANGED' && d.hiddenRisk));
  const gain = v.assetDeltas.filter((d) => d.direction === 'IN');
  const diffs = (v.simulation?.stateDiffs ?? []).filter((d) => d.suspicious || d.kind === 'OWNER' || d.kind === 'AUTHORITY');
  return h(
    'section',
    { class: 'card', id: 'deltas-card' },
    h('h3', {}, '잃는 것 vs 얻는 것', h('span', { class: 'en' }, 'Asset deltas & VM state diffs')),
    usdOutflow > 0
      ? h(
          'div',
          {
            class: `usd-outflow-banner ${v.verdict === 'REJECT' ? 'critical' : v.verdict === 'HOLD' ? 'warn' : 'safe'}`,
            id: 'usd-outflow-badge',
          },
          h('span', { class: 'usd-label' }, '💸 총 예상 유출 가치'),
          h('span', { class: 'usd-amount mono', id: 'usd-outflow-amount' }, `-${usdFormatted}`)
        )
      : null,
    h(
      'div',
      { class: 'deltas' },
      h(
        'div',
        { class: 'delta-col lose' },
        h('h4', {}, '🔻 잃는 것 (Lose)'),
        lose.length ? lose.map(deltaRow) : h('div', { class: 'empty' }, '감지된 유출 없음')
      ),
      h(
        'div',
        { class: 'delta-col gain' },
        h('h4', {}, '🔺 얻는 것 (Gain)'),
        gain.length ? gain.map(deltaRow) : h('div', { class: 'empty' }, '받는 자산 없음 — 대가 없는 서명')
      )
    ),
    diffs.length
      ? h(
          'div',
          { style: 'margin-top:8px' },
          h('div', { class: 'en', style: 'margin-bottom:4px' }, `Live VM Pre/Post state diff · ${v.simulation?.engine ?? 'simulation'}`),
          diffs.slice(0, 8).map((d) =>
            h(
              'div',
              { class: 'delta-row' },
              h('span', { class: 'amt mono' }, `${d.kind} ${d.before} → ${d.after} (${d.delta})`),
              h('span', { class: 'asset mono' }, short(d.account, 8, 6))
            )
          )
        )
      : v.simulation?.executed === false || !v.simulation
        ? h('div', { class: 'en', style: 'margin-top:6px' }, '정적 디코딩 기준 · 라이브 시뮬레이션 결과 수신 시 자동 갱신')
        : null
  );
}

function findingAlert(f: ThreatFinding): HTMLElement {
  const ko = RULE_KO[f.ruleCode];
  return h(
    'div',
    { class: `alert ${f.severity.toLowerCase()}`, 'data-rule': f.ruleCode },
    h('span', { class: 'sev' }, f.severity),
    h(
      'div',
      { class: 'body' },
      h('span', { class: 'title' }, ko ? ko.title : f.title),
      ko?.summary ? h('span', { class: 'summary' }, ko.summary) : null,
      h('span', { class: ko?.summary ? 'en' : 'summary' }, f.summary),
      f.affectedAddress ? h('span', { class: 'addr' }, f.affectedAddress) : null,
      h('span', { class: 'code' }, f.zeroDeltaMasking ? `${f.ruleCode} · $0 잔액 변화로 위장됨` : f.ruleCode)
    )
  );
}

function hiddenAuthorityCard(v: NormalizedVerdict): HTMLElement | null {
  const hidden = v.findings.filter((f) => f.zeroDeltaMasking || HIDDEN_AUTHORITY_RULES.test(f.ruleCode));
  if (!hidden.length && !v.authorityChanges.length) return null;
  return h(
    'section',
    { class: 'card', id: 'hidden-authority-card' },
    h('h3', {}, '🕵️ 숨겨진 권한 탈취 경고', h('span', { class: 'en' }, 'Hidden authority takeover'), h('span', { class: 'count' }, String(hidden.length + v.authorityChanges.length))),
    v.authorityChanges.map((a) =>
      h(
        'div',
        { class: 'alert critical' },
        h('span', { class: 'sev' }, a.irreversible ? '영구' : '변경'),
        h(
          'div',
          { class: 'body' },
          h('span', { class: 'title' }, `${a.authorityType} 권한 → 제3자 이전${a.zeroBalanceDeltaMasking ? ' ($0 Moved 위장)' : ''}`),
          h('span', { class: 'addr' }, `대상 ${short(a.targetAccount, 8, 6)}  →  새 권한자 ${short(a.newAuthority, 8, 6)}`),
          h('span', { class: 'summary' }, a.irreversible ? '서명 즉시 되돌릴 수 없습니다. 지갑 미리보기에는 잔액 변화 0으로 표시됩니다.' : '권한이 변경됩니다.')
        )
      )
    ),
    hidden.map(findingAlert)
  );
}

function otherFindingsCard(v: NormalizedVerdict): HTMLElement | null {
  const rest = v.findings.filter((f) => !(f.zeroDeltaMasking || HIDDEN_AUTHORITY_RULES.test(f.ruleCode)));
  if (!rest.length) return null;
  return h(
    'section',
    { class: 'card', id: 'findings-card' },
    h('h3', {}, '탐지된 위협', h('span', { class: 'en' }, 'Findings'), h('span', { class: 'count' }, String(rest.length))),
    rest.map(findingAlert)
  );
}

function evidenceCard(r: ReviewRecord): HTMLElement {
  const ev = r.localEvidence;
  const q = r.firstTxBase64 ? `?q=${encodeURIComponent(r.firstTxBase64)}&tab=proof` : '';
  const live = r.live;
  const liveLine = r.offchainMessage
    ? h('span', { class: 'live' }, h('span', { class: 'pill info' }, 'OFF-CHAIN'), '오프체인 메시지 결정론적 검사 완료')
    : live.status === 'pending'
      ? h('span', { class: 'live' }, h('span', { class: 'spinner' }), '로컬 LiteSVM 시뮬레이션 보강 중 (127.0.0.1:8999)…')
      : live.status === 'done'
        ? h(
            'span',
            { class: 'live' },
            h('span', { class: 'pill ok' }, 'LIVE VM'),
            `로컬 LiteSVM · ${live.latencyMs ?? '?'} ms · ${live.liveVerdict ?? '—'}`,
            live.upgradedVerdict ? h('span', { class: 'pill bad' }, '로컬 VM 결과로 판정 상향') : null
          )
        : live.status === 'unavailable'
          ? h('span', { class: 'live' }, h('span', { class: 'pill warn' }, 'OFFLINE'), '로컬 8999 프록시 미연결 — 100% 로컬 결정론 판정 적용 (원격 전송 0)')
          : h('span', { class: 'live' }, h('span', { class: 'pill info' }, 'OFFLINE ONLY'), '로컬 VM 보강 비활성화됨');
  return h(
    'section',
    { class: 'card', id: 'evidence-card' },
    h('h3', {}, '🔏 RFC 6962 서명 영수증', h('span', { class: 'en' }, 'Ed25519 evidence receipt')),
    ev
      ? h(
          'div',
          {},
          h('div', { class: 'hash-row' }, h('span', { class: 'k' }, `Receipt hash · seq #${ev.seq}`), h('span', { class: 'hash', id: 'receipt-hash' }, ev.receiptHash)),
          h('div', { class: 'hash-row' }, h('span', { class: 'k' }, `RFC 6962 leaf (0x00‖h) · index ${ev.leafIndex}/${ev.treeSize}`), h('span', { class: 'hash' }, ev.rfc6962LeafHash)),
          h('div', { class: 'hash-row' }, h('span', { class: 'k' }, `Merkle root · audit path ${ev.auditPath.length} node(s)`), h('span', { class: 'hash' }, ev.merkleRootHash)),
          h('div', { class: 'hash-row' }, h('span', { class: 'k' }, 'Ed25519 signer (local)'), h('span', { class: 'hash' }, ev.signerPubKeyHex)),
          live.serverReceiptHash
            ? h('div', { class: 'hash-row' }, h('span', { class: 'k' }, 'Server receipt (live)'), h('span', { class: 'hash' }, live.serverReceiptHash))
            : null
        )
      : h('div', { class: 'empty' }, '영수증 발급 실패 — 판정은 유효합니다'),
    h('div', { style: 'margin-top:8px;display:flex;flex-direction:column;gap:6px' }, liveLine, h('a', { href: `${WEB_CONSOLE_URL}/${q}`, target: '_blank', rel: 'noopener noreferrer', id: 'evidence-link' }, '웹에서 전체 증거 보기 ↗')),
    r.firstTxBase64
      ? h('details', { class: 'raw' }, h('summary', {}, '원본 트랜잭션 (base64)'), h('pre', {}, r.firstTxBase64))
      : null
  );
}

function renderActions(r: ReviewRecord) {
  const footer = $('actions');
  footer.replaceChildren();
  footer.hidden = false;
  const v = r.verdict.verdict;

  const blockBtn = h('button', { class: 'btn-block', id: 'btn-block', onclick: () => decide(false, false) }, '🛡️ 서명 차단하기 (권장)');

  if (v === 'ALLOW') {
    footer.append(
      h(
        'div',
        { class: 'btn-row' },
        h('button', { class: 'btn-ghost', id: 'btn-block', onclick: () => decide(false, false) }, '서명 차단'),
        h('button', { class: 'btn-proceed', id: 'btn-proceed', onclick: () => decide(true, false) }, '✅ 서명 진행')
      )
    );
    return;
  }

  const hasCritical = r.verdict.findings.some((f) => f.severity === 'CRITICAL');
  const hardLocked = Boolean(r.hardDenyActive) && v === 'REJECT' && hasCritical;

  if (hardLocked) {
    footer.append(
      h(
        'div',
        { class: 'ack', id: 'hard-deny-banner', style: 'cursor:default;border-color:rgba(239,68,68,.55);background:rgba(239,68,68,.12)' },
        h(
          'span',
          {},
          '🔒 Hard-Deny 정책 잠금 활성 — CRITICAL 위협은 강제 진행이 차단됩니다.',
          h('br'),
          h('span', { class: 'en' }, 'Hard-Deny lock active: CRITICAL REJECT cannot be overridden in this policy mode.')
        )
      ),
      blockBtn
    );
    blockBtn.focus();
    return;
  }

  const ack = h('input', { type: 'checkbox', id: 'ack-risk' }) as HTMLInputElement;
  const proceed = h(
    'button',
    { class: 'btn-danger', id: 'btn-proceed', disabled: true, onclick: () => decide(true, ack.checked) },
    '위험 감수하고 서명 진행'
  ) as HTMLButtonElement;
  ack.addEventListener('change', () => {
    proceed.disabled = !ack.checked;
  });
  footer.append(
    h(
      'label',
      { class: `ack ${v === 'HOLD' ? 'hold' : ''}`, for: 'ack-risk' },
      ack,
      h(
        'span',
        {},
        v === 'REJECT' ? '위험을 이해했으며 강제 진행합니다' : '검토 결과를 이해했으며 진행합니다',
        h('br'),
        h('span', { class: 'en' }, v === 'REJECT' ? 'I understand this can drain my wallet and still want to sign.' : 'I reviewed the warnings above.')
      )
    ),
    blockBtn,
    proceed
  );
  blockBtn.focus();
}

function render(r: ReviewRecord) {
  current = r;
  $('method').textContent = r.method;
  const app = $('app');
  const primaryPayloadCard = r.offchainMessage ? messageCard(r) : deltasCard(r);
  app.replaceChildren(
    heroCard(r),
    originCard(r),
    ...[primaryPayloadCard, hiddenAuthorityCard(r.verdict), otherFindingsCard(r.verdict)].filter((x): x is HTMLElement => !!x),
    evidenceCard(r)
  );
  document.title = `${VERDICT_UI[r.verdict.verdict].ko(r.verdict.riskScore)} · ProofGate`;
}

async function decide(approved: boolean, acknowledgedRisk: boolean) {
  if (decided || !current) return;
  decided = true;
  const msg: DecisionMessage = { type: MSG_DECISION, id, approved, acknowledgedRisk };
  $('actions').hidden = true;
  $('app').replaceChildren(
    h(
      'div',
      { class: 'done', id: 'decision-done' },
      h('div', { class: 'big' }, approved ? '✍️' : '🛡️'),
      h('strong', {}, approved ? '지갑으로 서명 요청을 넘겼습니다' : '서명이 차단되었습니다'),
      h('span', { class: 'en' }, approved ? 'Forwarded to your wallet.' : 'The wallet popup was never opened.')
    )
  );
  try {
    await chrome.runtime.sendMessage(msg);
  } catch {
    /* worker gone → the dApp side already fails closed */
  }
  setTimeout(() => window.close(), 700);
}

async function main() {
  if (!id) {
    $('app').replaceChildren(h('div', { class: 'loading' }, '잘못된 요청입니다.'));
    return;
  }
  const r = await loadRecord();
  if (!r) {
    $('app').replaceChildren(
      h('div', { class: 'loading' }, '이 요청은 이미 처리되었거나 만료되었습니다.', h('span', { class: 'en' }, 'Request already settled (fail-closed).'))
    );
    return;
  }
  render(r);
  renderActions(r);

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'session' || decided) return;
    const c = changes[reviewKey(id)];
    if (!c?.newValue) return;
    const next = c.newValue as ReviewRecord;
    const verdictChanged = next.verdict.verdict !== current?.verdict.verdict;
    render(next);
    if (verdictChanged) renderActions(next); // stricter live verdict → re-arm safeguards
  });

  // Keep the MV3 service worker (which holds the suspended signing call) alive while the user reads.
  setInterval(() => {
    chrome.runtime.sendMessage({ type: MSG_PING }).catch(() => undefined);
  }, 20_000);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') void decide(false, false);
  });
}

void main();

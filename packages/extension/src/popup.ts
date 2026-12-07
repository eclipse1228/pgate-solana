/** Toolbar popup: protection switch, policy profile, proxy URL, recent decisions. */
import { $, h } from './dom';
import {
  DEFAULT_SETTINGS,
  EXTENSION_VERSION,
  PROFILE_OPTIONS,
  STORAGE_LOG,
  STORAGE_SETTINGS,
  WEB_CONSOLE_URL,
  normalizeSettings,
  type ExtensionSettings,
  type LogEntry,
} from './shared';

let settings: ExtensionSettings = DEFAULT_SETTINGS;
let savedTimer: number | undefined;

async function save(patch: Partial<ExtensionSettings>) {
  settings = normalizeSettings({ ...settings, ...patch });
  await chrome.storage.local.set({ [STORAGE_SETTINGS]: settings });
  const el = document.getElementById('saved');
  if (el) {
    el.textContent = '저장됨 ✓';
    clearTimeout(savedTimer);
    savedTimer = window.setTimeout(() => (el.textContent = ''), 1400);
  }
}

function fmtTime(iso: string): string {
  const d = new Date(iso);
  return `${String(d.getMonth() + 1).padStart(2, '0')}/${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function logRow(e: LogEntry): HTMLElement {
  const pill =
    e.decision === 'BLOCKED' || e.decision === 'ABANDONED'
      ? h('span', { class: 'pill bad' }, e.decision === 'ABANDONED' ? '중단' : '차단')
      : e.verdict === 'BYPASS'
        ? h('span', { class: 'pill warn' }, '우회')
        : e.verdict === 'ALLOW'
          ? h('span', { class: 'pill ok' }, '통과')
          : h('span', { class: 'pill warn' }, '강제');
  return h(
    'div',
    { class: 'log-row', title: e.reason },
    pill,
    h(
      'div',
      { style: 'min-width:0' },
      h('div', { class: 'host' }, e.host),
      h('div', { class: 'sub' }, `${e.verdict} ${e.riskScore}/100 · ${e.headline}`)
    ),
    h('time', {}, fmtTime(e.atIso))
  );
}

function render(log: LogEntry[]) {
  const toggle = h('input', { type: 'checkbox', id: 'toggle-enabled' }) as HTMLInputElement;
  toggle.checked = settings.enabled;
  const statusText = h(
    'div',
    { class: `status-big ${settings.enabled ? 'on' : 'off'}`, id: 'status-text' },
    settings.enabled ? '🛡️ 보호 ON' : '⚠️ 보호 OFF'
  );
  toggle.addEventListener('change', async () => {
    await save({ enabled: toggle.checked });
    statusText.textContent = toggle.checked ? '🛡️ 보호 ON' : '⚠️ 보호 OFF';
    statusText.className = `status-big ${toggle.checked ? 'on' : 'off'}`;
  });

  const profileSel = h(
    'select',
    { id: 'profile' },
    PROFILE_OPTIONS.map((p) => {
      const o = h('option', { value: p.id }, `${p.label} — ${p.hint}`) as HTMLOptionElement;
      o.selected = p.id === settings.profileId;
      return o;
    })
  ) as HTMLSelectElement;
  profileSel.addEventListener('change', () => void save({ profileId: profileSel.value as ExtensionSettings['profileId'] }));

  const proxy = h('input', { type: 'url', id: 'proxy-url', spellcheck: 'false', placeholder: DEFAULT_SETTINGS.localProxyUrl }) as HTMLInputElement;
  proxy.value = settings.localProxyUrl;
  proxy.addEventListener('change', () => void save({ localProxyUrl: proxy.value }));

  const liveToggle = h('input', { type: 'checkbox', id: 'toggle-live' }) as HTMLInputElement;
  liveToggle.checked = settings.liveEnrichment;
  liveToggle.addEventListener('change', () => void save({ liveEnrichment: liveToggle.checked }));

  const hardDenyToggle = h('input', { type: 'checkbox', id: 'toggle-hard-deny' }) as HTMLInputElement;
  const forcedHardDeny = settings.profileId === 'institutional-multisig' || settings.profileId === 'ai-agent-x402';
  hardDenyToggle.checked = forcedHardDeny || settings.hardDenyCritical;
  hardDenyToggle.disabled = forcedHardDeny;
  hardDenyToggle.addEventListener('change', () => void save({ hardDenyCritical: hardDenyToggle.checked }));

  const recent = log.slice(0, 10);
  const blocked = log.filter((e) => e.decision !== 'APPROVED').length;
  const passed = log.filter((e) => e.decision === 'APPROVED').length;

  $('app').replaceChildren(
    h(
      'section',
      { class: 'card' },
      h(
        'div',
        { class: 'row' },
        h('div', {}, statusText, h('div', { class: 'en' }, '모든 사이트의 Solana 서명 요청을 지갑 팝업 전에 검사합니다')),
        h('label', { class: 'switch' }, toggle, h('span', { class: 'slider' }))
      )
    ),
    h(
      'section',
      { class: 'card', style: 'display:flex;flex-direction:column;gap:10px' },
      h('label', { class: 'field' }, '정책 프로필 (Policy profile)', profileSel),
      h('label', { class: 'field' }, '로컬 LiteSVM 프록시 URL (1.5s 타임아웃 후 100% 로컬 오프라인 판정 · 원격 전송 0)', proxy),
      h(
        'div',
        { class: 'row' },
        h('span', { class: 'muted', style: 'font-size:11px' }, '로컬 LiteSVM VM 시뮬레이션 보강 (판정은 더 엄격해지기만 함)'),
        h('label', { class: 'switch' }, liveToggle, h('span', { class: 'slider' }))
      ),
      h(
        'div',
        { class: 'row' },
        h(
          'span',
          { class: 'muted', style: 'font-size:11px' },
          forcedHardDeny
            ? '🔒 CRITICAL Hard-Deny 잠금 (기관/AI 프로필 강제 ON)'
            : '🔒 CRITICAL Hard-Deny 잠금 (강제 진행 버튼 제거)'
        ),
        h('label', { class: 'switch' }, hardDenyToggle, h('span', { class: 'slider' }))
      ),
      h('div', { class: 'saved', id: 'saved' })
    ),
    h(
      'section',
      { class: 'stats' },
      h('div', { class: 'stat' }, h('b', { style: 'color:#fca5a5' }, String(blocked)), h('span', {}, '차단')),
      h('div', { class: 'stat' }, h('b', { style: 'color:#6ee7b7' }, String(passed)), h('span', {}, '통과')),
      h('div', { class: 'stat' }, h('b', {}, String(log.length)), h('span', {}, '총 검사'))
    ),
    h(
      'section',
      { class: 'card' },
      h('h3', {}, '최근 검사 이력', h('span', { class: 'en' }, 'Last 10'), h('span', { class: 'count' }, String(recent.length))),
      recent.length
        ? h('div', { class: 'log', id: 'log' }, recent.map(logRow))
        : h('div', { class: 'empty', id: 'log' }, '아직 가로챈 서명 요청이 없습니다.')
    ),
    h(
      'div',
      { class: 'row', style: 'font-size:11px' },
      h('a', { href: `${WEB_CONSOLE_URL}/phishing-demo`, target: '_blank', rel: 'noopener' }, '피싱 데모로 테스트 ↗'),
      h('a', { href: WEB_CONSOLE_URL, target: '_blank', rel: 'noopener' }, '웹 콘솔 ↗')
    )
  );
}

async function main() {
  $('ver').textContent = EXTENSION_VERSION;
  const got = await chrome.storage.local.get([STORAGE_SETTINGS, STORAGE_LOG]);
  settings = normalizeSettings(got[STORAGE_SETTINGS]);
  const log: LogEntry[] = Array.isArray(got[STORAGE_LOG]) ? got[STORAGE_LOG] : [];
  render(log);
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[STORAGE_LOG]) {
      render(Array.isArray(changes[STORAGE_LOG].newValue) ? (changes[STORAGE_LOG].newValue as LogEntry[]) : []);
    }
  });
}

void main();

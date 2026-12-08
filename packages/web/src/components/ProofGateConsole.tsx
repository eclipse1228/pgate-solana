'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import * as Tabs from '@radix-ui/react-tabs';
import { Toaster, toast } from 'sonner';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Chrome,
  Copy,
  Cpu,
  ExternalLink,
  Eye,
  FileCode2,
  Fingerprint,
  GitBranch,
  Globe,
  Layers,
  Link2,
  Loader2,
  Lock,
  Network,
  Radar,
  RefreshCw,
  Scale,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TrendingDown,
  TrendingUp,
  Wallet,
  XCircle,
  Zap,
} from 'lucide-react';
import {
  detectAddressPoisoningFromHistory,
  getPolicyProfile,
  type EvidencePack,
  type NormalizedVerdict,
  type PolicyProfileId,
  type SimulationStateDiff,
  type ThreatFinding,
} from '@proofgate/core';
import { cn, truncateMiddle } from '@/lib/cn';
import {
  ADDRESS_POISONING_DEMO,
  detectOmniBadge,
  GITHUB_ACTIONS_CI_YAML,
  LIVE_ADDRESSES,
  SAFE_ANCHOR_IDL,
  VULNERABLE_ANCHOR_IDL,
} from '@/lib/soc-fixtures';
import type { WalletScanSummary } from '@/app/api/wallet-scan/route';
import { AuthorityFlowGraph } from './AuthorityFlowGraph';
import { CryptographicRail, type ServerPubKeys } from './CryptographicRail';
import { LangProvider, useLang } from './i18n';
import { RpcFirewallPane } from './RpcFirewallPane';
import { WatchdogPanel } from './WatchdogPanel';
import {
  DEMO_WALLET_SESSIONS,
  WalletConnectModal,
  type ConnectedWalletSession,
} from './WalletConnectModal';
import { WalletRevokePanel } from './WalletRevokePanel';

type AppView = 'home' | 'result' | 'firewall' | 'watchdog';
type ResultTab = 'summary' | 'graph' | 'proof';

interface LighthouseResponse {
  guardedTxBase64: string;
  ownerAssertionHex: string;
  lamportsAssertionHex?: string;
}

/**
 * Strips any accidental raw UPPER_SNAKE_CASE identifiers from primary user-facing copy.
 */
function sanitizeHumanText(text: string): string {
  return text
    .replace(/\b[A-Z]{2,}(?:_[A-Z0-9]+){2,}\b/g, '')
    .replace(/\(\s*\)/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

/**
 * Enhanced auto-detection badge for search input (KO/EN localized).
 */
function detectEnhancedInputBadge(raw: string, lang: 'ko' | 'en'): string | null {
  const s = raw.trim();
  if (!s) return null;
  if (/^https?:\/\/(www\.)?(solscan\.io|explorer\.solana\.com|solana\.fm)/i.test(s)) {
    return lang === 'ko' ? '솔스캔 URL' : 'Solscan URL';
  }
  const base = detectOmniBadge(s);
  if (!base) return null;
  switch (base) {
    case 'SQUADS':
      return 'Squads PDA';
    case 'MINT':
      return lang === 'ko' ? 'Token-2022 민트' : 'Token-2022 Mint';
    case 'RAW TX':
      return 'Base64 TX';
    case 'IDL':
      return 'Anchor IDL';
    case 'TX SIG':
      return lang === 'ko' ? 'TX 서명' : 'TX Sig';
    case 'BLINK':
      return 'Solana Blink';
    case 'EVM':
      return lang === 'ko' ? 'EVM 주소' : 'EVM Addr';
    case 'WALLET':
      return lang === 'ko' ? '솔라나 주소' : 'Solana Address';
    default:
      return base;
  }
}

/**
 * Prioritizes the highest-impact victim-facing finding first (e.g., hidden admin takeover
 * or Renouncement Theatre before supporting governance warnings like 0s timelock).
 */
function sortFindingsByImpact(findings: ThreatFinding[]): ThreatFinding[] {
  const rank = (f: ThreatFinding): number => {
    if (
      f.ruleCode === 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION' ||
      f.ruleCode === 'SOL_TOKEN2022_RENOUNCEMENT_THEATRE' ||
      f.ruleCode === 'SOL_SYSTEM_ASSIGN' ||
      f.ruleCode === 'SOL_MULTI_TOKEN_SWEEP_DRAIN' ||
      f.ruleCode === 'SOL_DECEPTIVE_DRAIN_INTENT' ||
      f.ruleCode === 'SOL_SIM_CPI_OWNER_MUTATION'
    ) {
      return 0;
    }
    if (f.severity === 'CRITICAL' && f.zeroDeltaMasking) return 1;
    if (f.severity === 'CRITICAL') return 2;
    if (f.severity === 'HIGH') return 3;
    if (f.severity === 'MEDIUM') return 4;
    return 5;
  };
  return [...findings].sort((a, b) => rank(a) - rank(b));
}

/**
 * Localizes backend-generated English displayedUiIntent strings cleanly when viewing in Korean.
 */
function localizeDisplayedIntent(raw: string, lang: 'ko' | 'en'): string {
  const cleaned = sanitizeHumanText(raw);
  if (lang === 'en') return cleaned;
  const squadsMatch = cleaned.match(/Squads v4 Proposal #(\d+)/i);
  if (squadsMatch) {
    return `Squads v4 멀티시그 제안 #${squadsMatch[1]} 승인 요청 (지갑 표시: 자산 변화 $0)`;
  }
  if (/Token-2022|SPL Mint/i.test(cleaned)) {
    return '토큰 발행·동결 권한 정상(포기 완료 ✓)으로 표시되는 상장 심사 대상 토큰';
  }
  return cleaned;
}

/**
 * Translates raw technical rule codes into crisp, plain-Korean victim-impact statements
 * so non-technical users understand the exact economic danger in 3 seconds.
 * NEVER exposes raw UPPER_SNAKE_CASE rule codes in primary title or summary.
 */
function translateFinding(
  f: ThreatFinding,
  lang: 'ko' | 'en'
): { title: string; summary: string; impactTag?: string } {
  if (lang === 'en') {
    return {
      title: sanitizeHumanText(f.title),
      summary: sanitizeHumanText(f.summary),
    };
  }

  switch (f.ruleCode) {
    // --- Squads v4 Multisig & Governance ---
    case 'SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION':
      return {
        title: '숨겨진 프로토콜 관리자 권한 탈취 명령 발견 ($0 변화 위장)',
        summary:
          '지갑 화면에는 자산 변화가 $0인 평범한 멀티시그 승인처럼 보이지만, 실제 내부 명령에는 금고와 프로토콜 관리자 권한을 공격자 주소로 넘기는 코드가 숨어 있습니다.',
        impactTag: '금고 전체 탈취',
      };
    case 'SOL_SQUADS_ZERO_TIMELOCK':
      return {
        title: '실행 대기 시간(Timelock) 0초 — 승인 즉시 실행 위험',
        summary:
          '서명이 모이자마자 단 1초의 대기 시간도 없이 즉시 실행되는 구조입니다. 해킹이나 오승인을 발견해도 거래를 취소할 골든타임이 전혀 없습니다.',
        impactTag: '즉시 실행',
      };
    case 'SOL_SQUADS_SHORT_TIMELOCK':
      return {
        title: '실행 대기 시간이 1시간 미만으로 너무 짧습니다',
        summary:
          '멀티시그 보안 대기 시간이 지나치게 짧아, 악성 제안이 통과되어도 운영팀이 이상 징후를 감지하고 대응할 시간이 부족합니다.',
        impactTag: '짧은 대기시간',
      };
    case 'SOL_SQUADS_SINGLE_SIGNER_THRESHOLD':
      return {
        title: '단 1명 서명으로 금고 출금 가능 (1-of-N 위험 설정)',
        summary:
          '멀티시그 승인 정족수가 1명으로 낮아져 있습니다. 서명자 중 단 한 명의 개인키만 유출되어도 전체 금고 자산을 단독으로 빼돌릴 수 있습니다.',
        impactTag: '단독 출금 위험',
      };
    case 'SOL_SQUADS_PARENT_MULTISIG_UNVERIFIED':
      return {
        title: '상위 멀티시그 설정 계정을 온체인에서 검증할 수 없습니다',
        summary:
          '이 제안이 속한 부모 멀티시그의 정족수·대기시간·관리자 권한을 블록체인에서 확인하지 못해, 안전을 보장할 수 없어 보수적으로 차단·보류합니다.',
        impactTag: '부모 미검증',
      };
    case 'SOL_SQUADS_CONTROLLED_MULTISIG':
      return {
        title: '투표 없이 멀티시그 규칙을 바꿀 수 있는 단독 관리자 존재',
        summary:
          '별도의 설정 관리자(Config Authority)가 지정되어 있어, 멀티시그 구성원 투표 없이도 서명자 추가나 정족수 축소가 가능한 중앙화 구조입니다.',
        impactTag: '단독 설정 권한',
      };
    case 'SOL_SQUADS_CONFIG_CHANGE_THRESHOLD':
      return {
        title: '멀티시그 승인 정족수를 낮추는 설정 변경 시도',
        summary:
          '금고 출금에 필요한 서명자 수를 임의로 변경하는 제안입니다. 정족수가 낮아지면 소수 키 탈취만으로 금고 전체가 위험해집니다.',
        impactTag: '정족수 변경',
      };
    case 'SOL_SQUADS_CONFIG_DISABLE_TIMELOCK':
      return {
        title: '멀티시그 보안 대기 시간(Timelock)을 0초로 해제 시도',
        summary:
          '기존의 실행 지연 안전장치를 완전히 꺼버리는 설정 변경입니다. 해제 즉시 향후 악성 제안이 방어 시간 없이 바로 실행될 수 있습니다.',
        impactTag: '안전장치 해제',
      };
    case 'SOL_SQUADS_CONFIG_ADD_MEMBER':
      return {
        title: '멀티시그에 새 서명자(외부 지갑)를 추가하는 제안',
        summary:
          '금고 승인 권한을 가진 새로운 지갑 주소를 멤버로 등록합니다. 공격자 지갑이 몰래 추가되면 멀티시그가 장악될 수 있습니다.',
        impactTag: '서명자 추가',
      };
    case 'SOL_SQUADS_SPENDING_LIMIT_ANY_DESTINATION':
      return {
        title: '수신처 제한 없는 무제한 지출 한도(Spending Limit) 설정',
        summary:
          '특정 멤버가 멀티시그 투표 없이도 아무 외부 지갑으로나 금고 자금을 직접 송금할 수 있는 우회 출금 한도를 열어줍니다.',
        impactTag: '우회 출금 허용',
      };
    case 'SOL_SQUADS_CONFIG_ADD_SPENDING_LIMIT':
      return {
        title: '금고 단독 지출 한도(Spending Limit) 추가 설정',
        summary:
          '멀티시그 정족수 승인 없이 지정된 한도 내에서 즉시 출금할 수 있는 권한을 부여합니다. 수신처와 한도 금액을 반드시 확인하세요.',
        impactTag: '지출 한도 추가',
      };
    case 'SOL_SQUADS_INNER_ALT_PRESENT':
      return {
        title: '외부 주소 조회표(ALT) 참조 — 실행 시점에 수신처 변조 가능',
        summary:
          '내부 명령이 외부 주소 테이블을 참조하고 있어 승인 시점과 실제 실행 시점의 대상 계정이 달라질 수 있어 안전을 위해 차단했습니다.',
        impactTag: '주소 테이블 변조',
      };
    case 'SOL_SQUADS_V4_PROPOSAL_REVIEW':
      return {
        title: '멀티시그 금고 설정 또는 제안 변경 — 사전 검토 필요',
        summary:
          '멀티시그 거버넌스 구성이나 금고 제안에 영향을 주는 작업이 포함되어 있습니다. 내부 실행 대상과 수신 주소를 꼭 대조하세요.',
        impactTag: '거버넌스 검토',
      };
    case 'SOL_SQUADS_CONFIG_UNKNOWN_ACTION':
      return {
        title: '알 수 없는 Squads 멀티시그 설정 명령 — 안전을 위해 차단',
        summary:
          '검증되지 않은 신규·비표준 멀티시그 ConfigAction 변형이 감지되었습니다. 우회 공격을 방지하기 위해 Fail-Closed 원칙으로 차단했습니다.',
        impactTag: '미확인 설정 명령',
      };

    // --- Wallet Drain / Sweep / Policy Limits ---
    case 'SOL_USD_OUTFLOW_LIMIT_EXCEEDED':
      return {
        title: '실시간 시세 기준 단일 거래 USD 유출 한도를 초과했습니다',
        summary:
          'Jupiter·Raydium 실시간 오라클 가격 기준으로 계산한 출금액이 정책의 1회 최대 달러($) 유출 한도를 초과했습니다. wBTC·고액 토큰 대량 탈취를 차단했습니다.',
        impactTag: 'USD 한도 초과',
      };
    case 'SOL_UNPRICED_LEGACY_TRANSFER':
      return {
        title: '민트 정보가 빠진 구형 토큰 전송(opcode 3) — 시세 검증 불가로 보류',
        summary:
          '구형 SPL/Token-2022 Transfer 명령은 토큰 종류(Mint)와 소수점 자리가 생략되어 있어 정적 분석만으로는 달러 손실액을 확인할 수 없습니다. TransferChecked(opcode 12) 또는 LiteSVM 시뮬레이션으로 검증하세요.',
        impactTag: '구형 전송 미검증',
      };
    case 'SOL_OFFCHAIN_SERIALIZED_TX_SMUGGLE':
      return {
        title: '오프체인 메시지 서명에 실제 솔라나 트랜잭션 바이트가 은닉되었습니다',
        summary:
          '일반 로그인 메시지처럼 위장했지만 실제로는 직렬화된 솔라나 트랜잭션 바이트입니다. 서명 시 지갑 자산이 탈취될 수 있어 즉시 차단했습니다.',
        impactTag: '트랜잭션 밀수 차단',
      };
    case 'SOL_T22_CONFIDENTIAL_TRANSFER':
      return {
        title: 'Token-2022 암호화 전송(Confidential Transfer) 감지 — 금액 검증 보류',
        summary:
          '전송 수량이 영지식 증명으로 암호화되어 사전 출금액을 확인할 수 없습니다. 우회 유출 방지를 위해 반드시 수동 검토가 필요합니다.',
        impactTag: '암호화 전송',
      };
    case 'SOL_NFT_OUTBOUND_TRANSFER':
      return {
        title: '고가 NFT(단일 수량 토큰) 외부 유출 감지 — 서명 전 확인 필요',
        summary:
          '소수점 0자리 단일 수량 자산(NFT)이 외부 지갑으로 이동합니다. 무료 민팅·에어드랍 위장 피싱이 아닌지 반드시 확인하세요.',
        impactTag: 'NFT 유출 주의',
      };
    case 'SOL_WALLET_ACTIVE_DELEGATE':
      return {
        title: '지갑 토큰 계정에 외부 위임 권한(Active Delegate)이 열려 있습니다',
        summary:
          '제3자 주소가 추가 서명 없이도 내 SPL/Token-2022 토큰을 빼갈 수 있는 위임 권한이 활성화되어 있습니다. 즉시 원클릭 권한 취소(Revoke)를 권장합니다.',
        impactTag: '활성 위임 위험',
      };
    case 'SOL_WALLET_FOREIGN_CLOSE_AUTHORITY':
      return {
        title: '토큰 계정의 폐쇄 권한(Close Authority)이 외부 주소로 설정됨',
        summary:
          '내 토큰 계정을 외부 주소가 임의로 닫고 렌트비(SOL)를 회수할 수 있는 상태입니다. 의도한 설정이 아니라면 계정을 점검하세요.',
        impactTag: '외부 폐쇄 권한',
      };
    case 'SOL_MULTI_TOKEN_SWEEP_DRAIN':
      return {
        title: '지갑 내 여러 토큰을 한 번에 싹쓸이하는 다중 자산 탈취(Sweep)',
        summary:
          '단 한 번의 서명 안에 지갑 속 여러 종류의 토큰을 외부 주소로 동시에 빼내는 명령이 묶여 있습니다. 전형적인 에어드랍 피싱 드레이너 수법입니다.',
        impactTag: '다중 토큰 탈취',
      };
    case 'SOL_TOKEN_OUTFLOW_LIMIT_EXCEEDED':
      return {
        title: '단일 거래 허용 토큰 출금 한도를 초과했습니다',
        summary:
          '설정한 1회 최대 토큰 송금 한도를 넘는 대량 출금이 시도되었습니다. 무단 송금이나 프롬프트 인젝션 피해를 막기 위해 즉시 차단했습니다.',
        impactTag: '토큰 한도 초과',
      };
    case 'SOL_POLICY_OUTFLOW_EXCEEDED':
      return {
        title: '허용된 SOL 출금 한도를 초과하는 대량 송금 시도',
        summary:
          '보안 정책에서 정한 단일 거래 최대 SOL 유출 한도를 초과합니다. 비정상적 대량 인출을 막기 위해 실행 전 차단했습니다.',
        impactTag: 'SOL 한도 초과',
      };
    case 'SOL_DECEPTIVE_DRAIN_INTENT':
      return {
        title: '화면엔 "에어드랍 수령 · 무료 인증"으로 속이고 실제로는 자산을 빼갑니다',
        summary:
          '웹사이트는 무료 보상 수령이나 지갑 로그인이라고 안내했지만, 실제 트랜잭션 바이트는 내 지갑의 SOL과 토큰을 외부로 유출합니다.',
        impactTag: '허위 화면 위장',
      };
    case 'SOL_SYSTEM_ASSIGN':
      return {
        title: '지갑 소유권 영구 탈취 ($0 변화 위장 · 출금 영구 잠김)',
        summary:
          '화면에는 잔액 변화가 0 SOL로 표시되지만, 서명하는 순간 내 지갑의 소유권이 공격자 프로그램으로 넘어가 본인이 다시는 출금할 수 없게 됩니다.',
        impactTag: '지갑 영구 잠김',
      };
    case 'SOL_PRIORITY_FEE_BOMB':
      return {
        title: '비정상적 고액 우선순위 수수료(가스비 폭탄) 탈취 시도',
        summary:
          '일반 송금보다 수백 배 높은 비정상 수수료를 설정해, 잔액 송금 없이도 지갑 SOL을 강제로 소진시키는 수수료 폭탄 공격입니다.',
        impactTag: '수수료 폭탄',
      };
    case 'SOL_DISALLOWED_RECIPIENT':
      return {
        title: '허용 목록에 없는 미등록 외부 주소로 송금 시도',
        summary:
          '사전에 승인된 화이트리스트 수신처가 아닌 알 수 없는 지갑 주소로 자금이 전송되려 해 정책에 따라 자동 차단했습니다.',
        impactTag: '미승인 수신처',
      };
    case 'SOL_UNKNOWN_PROGRAM_ID':
      return {
        title: '검증되지 않은 미확인 스마트컨트랙트 호출 감지',
        summary:
          '보안 화이트리스트에 등록되지 않은 출처 불명의 온체인 프로그램을 호출합니다. 내부에 숨겨진 자산 탈취 로직이 있을 수 있어 차단했습니다.',
        impactTag: '미확인 컨트랙트',
      };
    case 'SOL_DURABLE_NONCE_AUTHORITY_COMBO':
    case 'SOL_DURABLE_NONCE_OPAQUE_CALL':
    case 'SOL_DURABLE_NONCE_POLICY':
      return {
        title: '만료되지 않는 영구 서명(Durable Nonce) — 사후 기습 실행 위험',
        summary:
          '일반 거래처럼 1분 뒤 만료되지 않고 공격자가 서명을 보관했다가 나중에 유리한 시점에 기습 실행할 수 있는 구조입니다.',
        impactTag: '영구 서명 위험',
      };
    case 'SOL_PROTOCOL_ADMIN_MUTATION':
      return {
        title: '프로토콜 핵심 관리자 권한 변경 명령 감지',
        summary:
          '서비스의 관리자·금고 제어 키를 다른 주소로 변경하는 치명적 명령이 포함되어 있습니다. 의도한 거버넌스 작업이 아니라면 즉시 중단하세요.',
        impactTag: '관리자 변경',
      };
    case 'SOL_STAKE_AUTHORIZE_CHANGE':
    case 'SOL_STAKE_SET_LOCKUP':
      return {
        title: '스테이킹 계정 출금·관리 권한 이전 시도 ($0 변화 위장)',
        summary:
          '지갑 잔액 변화 없이 내 SOL 스테이킹 계정의 인출 권한을 공격자 주소로 넘기거나 락업 조건을 조작하는 공격입니다.',
        impactTag: '스테이킹 탈취',
      };

    // --- VM Simulation (LiteSVM / RPC Pre-Post State Diff) ---
    case 'SOL_SIM_MULTI_TOKEN_SWEEP':
      return {
        title: 'VM 사전 실행 결과: 여러 토큰 잔액이 동시에 외부로 빠져나갑니다',
        summary:
          '실제 가상머신 시뮬레이션에서 실행 전·후 계정 상태를 비교한 결과, 복수의 토큰 계좌에서 동시다발적인 자산 유출이 확인되었습니다.',
        impactTag: 'VM 스윕 확인',
      };
    case 'SOL_SIM_CPI_OWNER_MUTATION':
      return {
        title: 'VM 사전 실행 결과: 숨겨진 내부 호출(CPI)로 지갑 소유권이 변경됩니다',
        summary:
          '겉으로는 정상 컨트랙트 호출처럼 보였으나, 실제 VM 시뮬레이션 결과 내부 중첩 호출을 통해 내 계정의 소유자(Owner)가 공격자로 바뀌었습니다.',
        impactTag: '숨은 소유권 탈취',
      };
    case 'SOL_SIM_SPL_OWNER_MUTATION':
      return {
        title: 'VM 사전 실행 결과: 내 토큰 계좌 소유권이 다른 주소로 넘어갑니다',
        summary:
          '시뮬레이션 실행 후 토큰 계좌의 소유자가 변경되어, 보유 중인 토큰을 다시는 꺼낼 수 없게 되는 치명적 상태 변화가 포착되었습니다.',
        impactTag: '토큰 계좌 탈취',
      };
    case 'SOL_SIM_SPL_DELEGATE_MUTATION':
      return {
        title: 'VM 사전 실행 결과: 외부 주소에 내 토큰 무단 출금 권한이 부여됩니다',
        summary:
          '실행 후 제3자 대리인(Delegate)이 내 토큰 계좌에 등록되어, 이후 추가 서명 없이도 잔액을 빼갈 수 있게 됩니다.',
        impactTag: '무단 위임 등록',
      };
    case 'SOL_SIM_SPL_CLOSE_AUTHORITY_MUTATION':
      return {
        title: 'VM 사전 실행 결과: 토큰 계좌 강제 폐쇄 권한이 외부로 넘어갑니다',
        summary:
          '실행 후 외부 주소가 내 토큰 계좌를 닫고 예치금(Rent SOL)을 회수할 수 있도록 권한이 변경됩니다.',
        impactTag: '계좌 폐쇄권 이전',
      };
    case 'SOL_SIM_STAKE_STAKER_MUTATION':
    case 'SOL_SIM_STAKE_WITHDRAWER_MUTATION':
      return {
        title: 'VM 사전 실행 결과: 스테이킹 계좌 인출·관리 권한이 탈취됩니다',
        summary:
          '시뮬레이션 전·후 비교 결과 스테이킹된 SOL의 인출자 또는 관리자 주소가 변경되는 것으로 확인되었습니다.',
        impactTag: '스테이킹 권한 탈취',
      };
    case 'SOL_SIM_OUTFLOW_LIMIT_EXCEEDED':
      return {
        title: 'VM 사전 실행 결과: 실제 자산 유출액이 정책 한도를 초과합니다',
        summary:
          '겉보기 명령보다 실제 VM 실행 후 빠져나가는 SOL·토큰 순유출액이 허용 상한선을 초과해 실행 직전 차단했습니다.',
        impactTag: 'VM 한도 초과',
      };
    case 'SOL_LITESVM_HYDRATION_FAILED':
      return {
        title: 'LiteSVM 온체인 상태 동기화 실패 — 안전 원칙에 따라 실행 차단',
        summary:
          '메인넷·데브넷 최신 계정 상태나 주소 테이블을 가상머신으로 완전히 불러오지 못했습니다. 검증되지 않은 거래는 절대 통과시키지 않습니다.',
        impactTag: '검증 불가 차단',
      };
    case 'SOL_LITESVM_SIMULATION_FAILED':
    case 'SOL_SIMULATION_FAILED_FAIL_CLOSED':
      return {
        title: '가상머신 사전 시뮬레이션 실패 — 안전을 위해 자동 차단',
        summary:
          '트랜잭션이 가상머신 사전 실행 중 오류로 중단되었습니다. 실행 결과를 검증할 수 없는 거래는 서명하지 못하도록 차단합니다.',
        impactTag: '시뮬레이션 실패',
      };

    // --- AI Agent / x402 Payment Boundary ---
    case 'X402_HIDDEN_VALUE_MOVEMENT':
      return {
        title: 'AI 에이전트 결제 내역에 숨겨진 몰래 송금 명령 발견',
        summary:
          '승인된 x402 API 결제 금액 외에, AI 에이전트가 다른 주소로 자산을 몰래 빼돌리는 숨은 이체 명령이 트랜잭션 안에 끼워져 있습니다.',
        impactTag: '숨겨진 몰래 송금',
      };
    case 'X402_SPEND_LIMIT_EXCEEDED':
      return {
        title: 'AI 에이전트 1회 자동 결제 한도 초과',
        summary:
          '프롬프트 인젝션 등으로 인해 사전에 설정한 AI 에이전트 최대 결제 한도를 초과하는 송금이 시도되어 자동 차단했습니다.',
        impactTag: '결제 한도 초과',
      };
    case 'X402_RECIPIENT_NOT_ALLOWLISTED':
      return {
        title: 'AI 에이전트가 미승인 외부 지갑으로 결제를 시도했습니다',
        summary:
          '허용된 API 벤더 주소가 아닌 낯선 지갑으로 자금을 보내려 해 방화벽이 브로드캐스트 직전에 차단했습니다.',
        impactTag: '미승인 결제처',
      };
    case 'X402_DISALLOWED_PROGRAM':
      return {
        title: 'AI 에이전트 결제에 허용되지 않은 프로그램 호출 포함',
        summary:
          '단순 결제가 아닌 미허가 스마트컨트랙트를 호출하려 해 방화벽이 즉시 차단했습니다.',
        impactTag: '미허가 프로그램',
      };
    case 'X402_FEE_PAYER_NOT_ISOLATED':
    case 'X402_FEE_PAYER_REFERENCED':
      return {
        title: '수수료 대납 계좌(Fee Payer)가 공격 대상으로 노출되었습니다',
        summary:
          '가스비만 내야 하는 대납 계좌가 거래 명령의 출금·권한 변경 대상으로 참조되어 대납 지갑 자산이 탈취될 위험이 있습니다.',
        impactTag: '대납 지갑 노출',
      };

    // --- Token-2022 & Busan STO Custody ---
    case 'SOL_TOKEN2022_RENOUNCEMENT_THEATRE':
      return {
        title: '"발행권 포기 ✓" 위장 — 숨겨진 영구 압류·소각 권한 활성',
        summary:
          'Mint(발행)와 Freeze(동결) 권한을 포기해 기존 스캐너에서 초록불이 뜨지만, 실제로는 보유자 서명 없이 토큰을 전액 압류·소각할 수 있는 영구 위임 권한이 살아 있습니다.',
        impactTag: '전액 소각 가능',
      };
    case 'SOL_TOKEN2022_PERMANENT_DELEGATE':
      return {
        title: '보유자 서명 없이 토큰을 강제 압류·소각할 수 있는 권한 활성',
        summary:
          '지정된 영구 대리인 키가 투자자 동의나 서명 없이 지갑 내 토큰을 임의로 빼가거나 전액 소각할 수 있습니다.',
        impactTag: '무서명 압류권',
      };
    case 'SOL_TOKEN2022_DECLARED_ISSUER_HOLD':
    case 'SOL_TOKEN2022_DECLARED_REGULATED_SEIZURE':
      return {
        title: '공식 규제 발행사 권한 확인 (악성 위장 아님 · 정책 보류)',
        summary:
          '발행사가 공시한 공식 규제 준수 키와 온체인 권한 키가 정확히 일치합니다. 악성 러그풀이 아니므로 오탐 없이 컴플라이언스 검토(보류)로 분류합니다.',
        impactTag: '공시 키 일치',
      };
    case 'SOL_TOKEN2022_DECLARED_KEY_SUBSTITUTION':
      return {
        title: '공시된 발행사 키와 다른 미확인 권한 키로 바꿔치기 감지',
        summary:
          '정식 규제 발행사가 공개한 주소가 아닌 낯선 주소가 영구 압류 권한을 쥐고 있습니다. 사칭 토큰이거나 키 탈취 위험이 높습니다.',
        impactTag: '권한 키 사칭',
      };
    case 'SOL_TOKEN2022_MINT_CLOSE_AUTHORITY':
      return {
        title: '토큰 민트 계정 폐쇄 권한 활성',
        summary: '권한 보유자가 민트 계정을 폐쇄하거나 재초기화할 수 있어 상장·수탁 심사 시 확인이 필요합니다.',
        impactTag: '민트 폐쇄 가능',
      };
    case 'SOL_TOKEN2022_TRANSFER_HOOK_REVIEW':
      return {
        title: '송금 시 외부 프로그램(Transfer Hook) 자동 실행 설정',
        summary:
          '토큰을 주고받을 때마다 별도의 스마트컨트랙트가 자동 실행됩니다. 전송 차단(허니팟)이나 수수료 탈취 가능성이 있어 검증이 필요합니다.',
        impactTag: '외부 훅 실행',
      };
    case 'SOL_TOKEN2022_EXTREME_TRANSFER_FEE':
    case 'SOL_TOKEN2022_MUTABLE_TRANSFER_FEE':
      return {
        title: '과도하거나 임의 인상 가능한 토큰 전송 수수료 설정',
        summary:
          '매도·전송 시 과도한 세금이 떼이거나 발행자가 나중에 수수료를 100%까지 올려 출금을 막을 수 있는 구조입니다.',
        impactTag: '전송 세금 위험',
      };
    case 'SOL_TOKEN2022_DEFAULT_FROZEN':
    case 'SOL_TOKEN2022_PAUSABLE_AUTHORITY':
      return {
        title: '투자자 계좌 기본 동결 또는 전체 거래 정지 권한 활성',
        summary:
          '토큰을 받은 직후 계좌가 동결되거나 발행자가 언제든 전체 전송을 중단시킬 수 있는 권한이 설정되어 있습니다.',
        impactTag: '거래 동결 권한',
      };

    // --- Address Poisoning & Phishing ---
    case 'SOL_ADDRESS_POISONING_DUST_SPOOF':
    case 'SOL_LOOKALIKE_ADDRESS':
      return {
        title: '앞·뒤 글자만 똑같이 만든 가짜 주소 오염(Address Poisoning) 피싱',
        summary:
          '최근 거래처와 앞뒤 문자열이 똑같은 가짜 주소를 소액 송금으로 심어두어 복사·붙여넣기 오송금을 유도하는 사기 주소입니다.',
        impactTag: '유사 주소 사기',
      };
    case 'SOL_PHISHING_ORIGIN_DOMAIN':
      return {
        title: '알려진 피싱 사기 웹사이트에서 요청된 서명입니다',
        summary:
          '신고된 악성 피싱 도메인에서 발생한 지갑 서명 요청입니다. 즉시 브라우저 탭을 닫고 서명을 거부하세요.',
        impactTag: '피싱 도메인',
      };

    // --- Anchor IDL & BPF Program Security ---
    case 'SOL_IDL_UNPINNED_CPI_PROGRAM':
      return {
        title: '외부 컨트랙트 주소 미고정 — 가짜 프로그램 바꿔치기 취약점',
        summary:
          '호출할 외부 프로그램 ID가 코드에 고정되지 않아 공격자가 가짜 오라클·금고 컨트랙트를 끼워 넣어 자산을 빼돌릴 수 있습니다.',
        impactTag: 'CPI 바꿔치기',
      };
    case 'SOL_IDL_OWNER_CHECK_UNDECLARED':
      return {
        title: '계정 소유자 검증 누락 — 위조 데이터 계정 주입 가능',
        summary:
          '입력 계정의 소유자 검증이 선언되지 않아 공격자가 조작한 가짜 계정을 넣어 프로토콜 로직을 속일 수 있습니다.',
        impactTag: '위조 계정 주입',
      };
    case 'SOL_IDL_TOKEN_MINT_UNRELATED':
    case 'SOL_IDL_TOKEN_INTERFACE_UNPINNED':
      return {
        title: '토큰 민트·프로그램 일치 검증 누락 — 가짜 토큰 담보 주입 위험',
        summary:
          '금고와 토큰 민트 간 연결 제약이 빠져 있어 가치가 0원인 위조 토큰으로 정상 담보를 대체할 수 있는 취약점입니다.',
        impactTag: '가짜 토큰 주입',
      };
    case 'SOL_IDL_UNCONSTRAINED_WRITABLE':
      return {
        title: '서명자·제약 조건 없는 쓰기 가능 계정 노출',
        summary:
          '누구나 임의의 계정을 쓰기 가능 상태로 넘겨 내부 상태를 덮어쓸 수 있는 치명적 설계 누락입니다.',
        impactTag: '임의 상태 변조',
      };
    case 'SOL_IDL_NONCANONICAL_BUMP':
    case 'SOL_IDL_PDA_NO_DOMAIN_SEPARATOR':
      return {
        title: 'PDA 주소 생성 규칙 취약 — 중복·충돌 계정 우회 가능',
        summary:
          '정규 시드(Canonical Bump) 또는 도메인 접두사가 누락되어 공격자가 의도치 않은 주소로 권한 검사를 우회할 수 있습니다.',
        impactTag: 'PDA 충돌 취약점',
      };
    case 'SOL_IDL_SYSVAR_UNPINNED':
    case 'SOL_IDL_SYSVAR_ADDRESS_MISMATCH':
      return {
        title: '시스템 변수(Sysvar) 주소 미고정 — 가짜 시간·명령 주입 가능',
        summary: '솔라나 시스템 계정의 고정 주소 검증이 없어 위조된 시스템 데이터를 주입할 수 있습니다.',
        impactTag: 'Sysvar 위조',
      };
    case 'SOL_BPF_UPGRADE_AUTHORITY_ACTIVE':
    case 'SOL_IDL_UPGRADE_AUTHORITY_LIVE':
      return {
        title: '배포된 컨트랙트 코드를 관리자가 언제든 교체할 수 있는 상태',
        summary:
          '프로그램 업그레이드 권한이 살아 있어, 관리자 키가 탈취되면 정상 서비스가 순식간에 자산 탈취 코드로 바뀔 수 있습니다.',
        impactTag: '코드 교체 가능',
      };
    case 'SOL_IDL_UPGRADE_AUTHORITY_UNVERIFIABLE':
      return {
        title: '프로그램 업그레이드 권한 상태를 온체인에서 확인할 수 없습니다',
        summary: '배포된 프로그램의 변경 가능 여부를 검증하지 못해 상장·배포 전 수동 확인이 필요합니다.',
        impactTag: '업그레이드 미확인',
      };
    case 'INTENT_PAYLOAD_MISMATCH':
      return {
        title: '화면 안내 문구와 실제 실행될 블록체인 명령이 서로 다릅니다',
        summary:
          '사용자에게 표시된 설명과 실제 트랜잭션 바이트가 일치하지 않아 숨겨진 악성 동작이 실행될 위험이 높습니다.',
        impactTag: '화면·실행 불일치',
      };

    default:
      return {
        title: sanitizeHumanText(f.title) || '보안 정책 위반 항목 감지',
        summary: sanitizeHumanText(f.summary) || '정책 기준에 위배되는 온체인 동작이 탐지되었습니다.',
      };
  }
}

/**
 * RugCheck x VirusTotal 0.2-second glanceable SVG Radial Risk Ring Gauge (tabular-nums).
 */
function RiskScoreGauge({
  score,
  verdict,
  lang,
}: {
  score: number;
  verdict: NormalizedVerdict['verdict'];
  lang: 'ko' | 'en';
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const r = 40;
  const circumference = 2 * Math.PI * r;
  const dashOffset = circumference * (1 - clamped / 100);
  const strokeColor =
    verdict === 'REJECT' ? '#F05252' : verdict === 'HOLD' ? '#F5A623' : '#10B981';
  const trackColor =
    verdict === 'REJECT'
      ? 'rgba(240,82,82,0.14)'
      : verdict === 'HOLD'
        ? 'rgba(245,166,35,0.14)'
        : 'rgba(16,185,129,0.14)';
  const textColor =
    verdict === 'REJECT'
      ? 'text-red-400'
      : verdict === 'HOLD'
        ? 'text-amber-300'
        : 'text-emerald-400';
  const gradeWord =
    verdict === 'REJECT'
      ? lang === 'ko'
        ? '즉시 차단'
        : 'CRITICAL'
      : verdict === 'HOLD'
        ? lang === 'ko'
          ? '조건부 보류'
          : 'WARNING'
        : lang === 'ko'
          ? '안전 통과'
          : 'SAFE';

  return (
    <div className="flex flex-col items-center justify-center rounded-[6px] border border-[#232B3A] bg-[#06070A] px-4 py-3.5 shrink-0 min-w-[120px]">
      <div className="text-[10px] font-medium tracking-wide text-slate-500 uppercase">
        {lang === 'ko' ? '위험도 지수' : 'Risk Score'}
      </div>
      <div className="relative mt-1.5 h-[96px] w-[96px]">
        <svg viewBox="0 0 100 100" className="h-full w-full -rotate-90">
          {/* Outer subtle tick dial */}
          <circle
            cx="50"
            cy="50"
            r="46"
            fill="none"
            stroke="rgba(255,255,255,0.06)"
            strokeWidth="1"
            strokeDasharray="2 5.2"
          />
          {/* Track */}
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={trackColor}
            strokeWidth="7"
          />
          {/* Progress Arc */}
          <circle
            cx="50"
            cy="50"
            r={r}
            fill="none"
            stroke={strokeColor}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className={cn(
              'font-mono-tight text-[28px] font-bold leading-none tracking-tight',
              textColor
            )}
          >
            {clamped}
          </span>
          <span className="mt-1 font-mono-tight text-[10px] text-slate-500">/ 100</span>
        </div>
      </div>
      <div
        className={cn(
          'mt-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold tracking-tight',
          verdict === 'REJECT'
            ? 'bg-red-500/12 text-red-300'
            : verdict === 'HOLD'
              ? 'bg-amber-500/12 text-amber-300'
              : 'bg-emerald-500/12 text-emerald-300'
        )}
      >
        {gradeWord}
      </div>
    </div>
  );
}

/**
 * Pocket Universe x Blowfish plain-language economic impact copy.
 * NEVER exposes raw UPPER_SNAKE_CASE rule codes anywhere.
 */
function getEconomicImpactCopy(
  v: NormalizedVerdict,
  lang: 'ko' | 'en'
): { headline: string; youLose: string; youReceive: string } {
  const rules = new Set(v.findings.map((f) => f.ruleCode));

  if (rules.has('SOL_SQUADS_INNER_PROTOCOL_ADMIN_MUTATION')) {
    return lang === 'ko'
      ? {
          headline:
            '지갑 화면엔 $0 변화로 보이지만, 서명하면 금고 관리자 권한 전체가 공격자에게 넘어갑니다.',
          youLose: '금고 · 프로토콜 전체 관리자 제어권 (되돌릴 수 없음)',
          youReceive: '없음 ($0 — 대가 없이 제어권 상실)',
        }
      : {
          headline:
            'Wallet shows $0 change, but signing transfers full vault & protocol admin control to an attacker.',
          youLose: 'Full Vault & Protocol Admin Control (Irreversible)',
          youReceive: 'Nothing ($0 in return)',
        };
  }

  if (
    rules.has('SOL_MULTI_TOKEN_SWEEP_DRAIN') ||
    rules.has('SOL_SIM_MULTI_TOKEN_SWEEP') ||
    rules.has('SOL_DECEPTIVE_DRAIN_INTENT')
  ) {
    return lang === 'ko'
      ? {
          headline:
            '무료 수령·인증 화면으로 속이지만, 서명 즉시 지갑의 SOL과 보유 토큰 여러 종이 공격자에게 전액 빠져나갑니다.',
          youLose: '지갑 내 SOL 및 다수 SPL 토큰 전액 (일괄 스윕)',
          youReceive: '없음 ($0 — 에어드랍 사칭 피싱)',
        }
      : {
          headline:
            'Disguised as a free claim, but signing sweeps SOL and multiple SPL tokens straight to an attacker wallet.',
          youLose: 'SOL + Multiple SPL Token Balances (Multi-Asset Sweep)',
          youReceive: 'Nothing ($0 in return)',
        };
  }

  if (
    rules.has('SOL_SQUADS_CONFIG_CHANGE_THRESHOLD') ||
    rules.has('SOL_SQUADS_CONFIG_DISABLE_TIMELOCK') ||
    rules.has('SOL_SQUADS_CONFIG_ADD_MEMBER') ||
    rules.has('SOL_SQUADS_SPENDING_LIMIT_ANY_DESTINATION') ||
    rules.has('SOL_SQUADS_SINGLE_SIGNER_THRESHOLD')
  ) {
    return lang === 'ko'
      ? {
          headline:
            '자산 이동은 $0처럼 보이지만, 멀티시그 보안 규칙을 무력화해 외부인이 금고를 단독 출금할 수 있게 바꿉니다.',
          youLose: '멀티시그 정족수·대기시간 방어막 (단독 탈취 가능 상태)',
          youReceive: '없음 ($0 — 거버넌스 장악 시도)',
        }
      : {
          headline:
            'Shows $0 movement, yet weakens multisig quorum/timelock so an attacker can drain the vault unilaterally.',
          youLose: 'Multisig Quorum & Timelock Protection',
          youReceive: 'Nothing ($0 governance takeover)',
        };
  }

  if (
    rules.has('SOL_TOKEN2022_RENOUNCEMENT_THEATRE') ||
    rules.has('SOL_TOKEN2022_PERMANENT_DELEGATE') ||
    rules.has('SOL_TOKEN2022_DECLARED_KEY_SUBSTITUTION')
  ) {
    return lang === 'ko'
      ? {
          headline:
            '발행·동결권을 포기한 것처럼 위장했지만, 보유자 서명 없이 토큰을 전액 압류·소각할 수 있는 숨은 권한이 살아 있습니다.',
          youLose: '보유 토큰 100% 무서명 압류 · 소각 위험 (상장 불가)',
          youReceive: '없음 (발행권 포기 ✓ 표시로 투자자 착시 유발)',
        }
      : {
          headline:
            'Disguised as Mint/Freeze revoked, yet a hidden PermanentDelegate can seize or burn 100% of holder balances without signature.',
          youLose: '100% of Held Token Balance (Unilateral Burn/Seize Risk)',
          youReceive: 'Nothing (Renouncement Theatre)',
        };
  }

  if (
    rules.has('SOL_TOKEN2022_DECLARED_ISSUER_HOLD') ||
    rules.has('SOL_TOKEN2022_DECLARED_REGULATED_SEIZURE')
  ) {
    return lang === 'ko'
      ? {
          headline:
            '공식 규제 발행사(Paxos)의 공시 키와 온체인 권한이 정확히 일치합니다. 악성 위장이 아니므로 정책 검토(보류)로 분류합니다.',
          youLose: '악성 탈취 정황 없음 (법정 규제 준수 권한만 활성)',
          youReceive: '규제 공시 키 온체인 일치 검증 완료',
        }
      : {
          headline:
            'Matches the published regulated issuer compliance key (Paxos). Not malicious — classified as HOLD for policy review.',
          youLose: 'No malicious takeover (published regulatory compliance key only)',
          youReceive: 'Verified on-chain compliance key match',
        };
  }

  if (rules.has('SOL_SYSTEM_ASSIGN') || rules.has('SOL_SIM_CPI_OWNER_MUTATION')) {
    return lang === 'ko'
      ? {
          headline:
            '잔액 변화는 0 SOL로 보이지만, 서명 즉시 내 지갑 소유권이 공격자에게 넘어가 영구 잠김됩니다.',
          youLose: '지갑 전체 자산 출금 권한 (영구 잠김)',
          youReceive: '없음 (0 SOL — 대가 없이 지갑 탈취)',
        }
      : {
          headline:
            'Shows 0 SOL change, but signing reassigns your wallet owner and permanently locks you out of your funds.',
          youLose: 'Permanent Wallet Ownership & Withdrawal Control',
          youReceive: 'Nothing (0 SOL in return)',
        };
  }

  if (
    rules.has('SOL_TOKEN_OUTFLOW_LIMIT_EXCEEDED') ||
    rules.has('SOL_POLICY_OUTFLOW_EXCEEDED') ||
    rules.has('SOL_SIM_OUTFLOW_LIMIT_EXCEEDED') ||
    rules.has('X402_HIDDEN_VALUE_MOVEMENT') ||
    rules.has('X402_SPEND_LIMIT_EXCEEDED')
  ) {
    return lang === 'ko'
      ? {
          headline:
            '허용 한도를 초과하거나 결제 내역에 숨겨진 무단 자산 유출이 탐지되어 실행 직전 차단했습니다.',
          youLose: '정책 한도를 초과하는 지갑 SOL · 토큰 유출',
          youReceive: '없음 (방화벽이 브로드캐스트 전단 차단)',
        }
      : {
          headline:
            'Hidden value movement or policy cap breach detected. Blocked before broadcast.',
          youLose: 'Unauthorized SOL / Token Outflow Above Policy Cap',
          youReceive: 'Nothing (Blocked pre-broadcast)',
        };
  }

  if (rules.has('SOL_ADDRESS_POISONING_DUST_SPOOF') || rules.has('SOL_LOOKALIKE_ADDRESS')) {
    return lang === 'ko'
      ? {
          headline:
            '최근 거래처와 앞·뒤 글자만 똑같이 위장한 가짜 피싱 주소입니다. 절대 송금하지 마세요.',
          youLose: '송금 자산 전액 (공격자 유사 주소로 오송금)',
          youReceive: '없음 ($0 — 복사·붙여넣기 실수 유도)',
        }
      : {
          headline:
            'Lookalike vanity phishing address mimicking your recent trusted counterparty. Do not send funds.',
          youLose: '100% of Transferred Funds to Spoofed Address',
          youReceive: 'Nothing (Address Poisoning Dust Trap)',
        };
  }

  if (rules.has('SOL_LITESVM_HYDRATION_FAILED') || rules.has('SOL_LITESVM_SIMULATION_FAILED')) {
    return lang === 'ko'
      ? {
          headline:
            '가상머신(LiteSVM) 사전 실행 검증을 완료할 수 없어 안전 원칙에 따라 서명을 차단했습니다.',
          youLose: '미검증 온체인 실행 결과 (알 수 없는 자산 변동 위험)',
          youReceive: '없음 (검증 완료 전까지 실행 보류)',
        }
      : {
          headline:
            'LiteSVM pre-execution simulation could not verify state safely. Blocked fail-closed.',
          youLose: 'Unverified On-Chain Execution Outcome',
          youReceive: 'Nothing (Fail-Closed Protection)',
        };
  }

  if (v.anchorIdlReport && v.verdict === 'REJECT') {
    return lang === 'ko'
      ? {
          headline:
            '가짜 컨트랙트 주입과 계정 위조가 가능한 치명적 스마트컨트랙트 취약점이 발견되어 배포를 차단합니다.',
          youLose: '컨트랙트 예치 자산 탈취 위험 (외부 호출 미고정 · 소유자 검증 누락)',
          youReceive: '배포 전 CI 게이트에서 사전 차단됨',
        }
      : {
          headline:
            'Critical smart-contract vulnerabilities detected (unpinned CPI / missing owner check). Deployment blocked.',
          youLose: 'Protocol Vault Exposure via Spoofed CPI / Account Injection',
          youReceive: 'Blocked Pre-Deploy in CI Gate',
        };
  }

  if (v.verdict === 'REJECT') {
    return lang === 'ko'
      ? {
          headline: '숨겨진 치명적 권한 변경이나 무단 자산 유출이 탐지되어 서명·실행을 즉시 차단했습니다.',
          youLose: '계정 권한 또는 지갑 자산 제어권 상실 위험',
          youReceive: '없음 (실행 전 자동 차단됨)',
        }
      : {
          headline: 'Critical hidden authority mutation or unauthorized drain detected. Blocked.',
          youLose: 'Account Authority / Asset Control',
          youReceive: 'Nothing (Blocked)',
        };
  }

  if (v.verdict === 'HOLD') {
    return lang === 'ko'
      ? {
          headline: '사전 검토가 필요한 관리·규제 권한이 확인되어 조건부 보류(HOLD)로 분류했습니다.',
          youLose: '즉각적 탈취 정황 없음 (운영·컴플라이언스 확인 필요)',
          youReceive: '정책 검토 후 안전하게 승인 가능',
        }
      : {
          headline: 'Administrative or compliance authority requires review (HOLD).',
          youLose: 'No active hijack detected (policy confirmation required)',
          youReceive: 'Safe to proceed after compliance check',
        };
  }

  return lang === 'ko'
    ? {
        headline: '숨겨진 권한 탈취나 위험 확장이 발견되지 않은 안전한 요청입니다.',
        youLose: '위험 권한 변경 없음',
        youReceive: '정상 실행 · 상장 승인 가능',
      }
    : {
        headline: 'No hidden authority takeovers or dangerous extensions detected. Safe to proceed.',
        youLose: 'No authority risk detected',
        youReceive: 'Clean execution / listing approved',
      };
}

/**
 * VM Pre/Post State Diff Visualizer (LiteSVM / RPC simulateTransaction)
 */
function SimulationStateDiffCard({
  verdict,
  lang,
}: {
  verdict: NormalizedVerdict;
  lang: 'ko' | 'en';
}) {
  const sim = verdict.simulation;
  if (!sim || (!sim.executed && (!sim.stateDiffs || sim.stateDiffs.length === 0))) {
    return null;
  }
  const diffs: SimulationStateDiff[] = sim.stateDiffs ?? [];
  const engineLabel =
    sim.engine === 'litesvm-mainnet-fork'
      ? lang === 'ko'
        ? 'LiteSVM v1.6.3 메인넷 포크 시뮬레이션'
        : 'LiteSVM v1.6.3 Mainnet-Fork VM'
      : lang === 'ko'
        ? '솔라나 RPC 사전 시뮬레이션'
        : 'Solana RPC Pre-Execution Simulation';

  function kindBadge(kind: SimulationStateDiff['kind']) {
    switch (kind) {
      case 'SOL':
        return { label: 'SOL', cls: 'border-sky-500/30 bg-sky-500/10 text-sky-300' };
      case 'SPL_TOKEN':
        return { label: 'SPL', cls: 'border-violet-500/30 bg-violet-500/10 text-violet-300' };
      case 'OWNER':
        return {
          label: lang === 'ko' ? '소유권' : 'OWNER',
          cls: 'border-red-500/40 bg-red-500/15 text-red-300',
        };
      case 'AUTHORITY':
        return {
          label: lang === 'ko' ? '권한' : 'AUTH',
          cls: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
        };
    }
  }

  return (
    <div className="mt-4 rounded-[6px] border border-[#232B3A] bg-[#06070A] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-cyan-400" />
          <span className="text-xs font-semibold text-white">
            {lang === 'ko'
              ? '실제 VM 사전 실행 상태 변화 (실행 전 → 실행 후)'
              : 'Live VM Pre/Post State Diff (Before → After)'}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 font-mono-tight text-[10px]">
          <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-semibold text-cyan-300">
            {engineLabel}
          </span>
          {typeof sim.unitsConsumed === 'number' && (
            <span className="rounded-md border border-[#232B3A] bg-[#0D1017] px-2 py-0.5 text-slate-400">
              {sim.unitsConsumed.toLocaleString()} CU
            </span>
          )}
        </div>
      </div>

      {diffs.length > 0 ? (
        <div className="mt-3 divide-y divide-white/[0.06] overflow-hidden rounded-lg border border-[#1E2635] bg-[#0D1017]">
          {diffs.map((d, idx) => {
            const kb = kindBadge(d.kind);
            const isDebit = d.suspicious || d.delta.trim().startsWith('-');
            const isCredit = !d.suspicious && d.delta.trim().startsWith('+');
            return (
              <div
                key={`${d.account}-${d.kind}-${idx}`}
                className={cn(
                  'grid grid-cols-1 gap-2 px-3.5 py-2.5 text-xs sm:grid-cols-12 sm:items-center',
                  d.suspicious && 'bg-red-500/[0.05]'
                )}
              >
                <div className="flex items-center gap-2 sm:col-span-4 min-w-0">
                  <span
                    className={cn(
                      'shrink-0 rounded border px-1.5 py-0.5 font-mono-tight text-[10px] font-semibold',
                      kb.cls
                    )}
                  >
                    {kb.label}
                  </span>
                  <span className="truncate font-mono-tight text-[11px] text-slate-200" title={d.account}>
                    {truncateMiddle(d.account, 6, 5)}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono-tight text-[11px] sm:col-span-5">
                  <span className="text-slate-400">{d.before}</span>
                  <ArrowRight className="h-3 w-3 shrink-0 text-slate-600" />
                  <span className={d.suspicious ? 'font-semibold text-red-300' : 'font-semibold text-white'}>
                    {d.after}
                  </span>
                </div>
                <div className="sm:col-span-3 sm:text-right">
                  <span
                    className={cn(
                      'inline-flex items-center rounded-md px-2 py-0.5 font-mono-tight text-[11px] font-bold',
                      isDebit
                        ? 'bg-red-500/15 text-red-300'
                        : isCredit
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-white/[0.06] text-slate-300'
                    )}
                  >
                    {d.delta}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1A202C] bg-[#0D1017] px-3 py-2 text-xs text-slate-400">
          <span>
            {sim.err
              ? lang === 'ko'
                ? `VM 시뮬레이션 중단: ${sanitizeHumanText(sim.err)}`
                : `VM halted: ${sanitizeHumanText(sim.err)}`
              : lang === 'ko'
                ? '시뮬레이션 잔액 변동 없음 ($0) — 정적 권한 규칙으로 최종 판정 완료'
                : 'Zero balance delta in simulation — verified with deterministic authority rules'}
          </span>
          {sim.toctouWarning && (
            <span className="rounded bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
              {lang === 'ko' ? '실행 시점 상태 변조 주의' : 'TOCTOU Warning'}
            </span>
          )}
        </div>
      )}
    </div>
  );
}

export function ProofGateConsole() {
  return (
    <LangProvider>
      <Toaster
        theme="dark"
        position="bottom-right"
        toastOptions={{
          classNames: {
            toast:
              '!bg-[#0D1017] !border !border-[#334155] !text-slate-100 !text-xs !rounded-[6px]',
          },
        }}
      />
      <ProofGateConsoleInner />
    </LangProvider>
  );
}

function ProofGateConsoleInner() {
  const { lang, setLang, t } = useLang();

  // 4-Surface Navigation State
  const [view, setView] = useState<AppView>('home');
  const [resultTab, setResultTab] = useState<ResultTab>('summary');
  const [cluster, setCluster] = useState<'mainnet-beta' | 'devnet'>('mainnet-beta');
  const [policyProfileId, setPolicyProfileId] = useState<PolicyProfileId>('busan-sto-custody');
  const [searchInput, setSearchInput] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [loadingLabel, setLoadingLabel] = useState<string>('');

  // Live Inspection State
  const [verdict, setVerdict] = useState<NormalizedVerdict | null>(null);
  const [evidencePack, setEvidencePack] = useState<EvidencePack | null>(null);
  const [serverPubKeys, setServerPubKeys] = useState<ServerPubKeys | null>(null);
  const [activeSolanaTxBase64, setActiveSolanaTxBase64] = useState<string | null>(null);
  const [lighthouseResult, setLighthouseResult] = useState<LighthouseResponse | null>(null);
  const [lighthouseLoading, setLighthouseLoading] = useState(false);

  // Connected Wallet (Non-Custodial Read-Only)
  const [walletModalOpen, setWalletModalOpen] = useState(false);
  const [walletSession, setWalletSession] = useState<ConnectedWalletSession | null>(null);
  const [walletScanSummary, setWalletScanSummary] = useState<WalletScanSummary | null>(null);
  const [walletScanning, setWalletScanning] = useState(false);

  // Tab 1 Accordion, VisualSign ClearSign toggle & Tab 2 Graph Filter + CI YAML
  const [showCiYaml, setShowCiYaml] = useState(false);
  const [clearSignExpanded, setClearSignExpanded] = useState(false);
  const [expandedFindingIds, setExpandedFindingIds] = useState<Record<string, boolean>>({});
  const [activeNodeFilter, setActiveNodeFilter] = useState<string | null>(null);

  const homeInputRef = useRef<HTMLInputElement | null>(null);
  const resultInputRef = useRef<HTMLInputElement | null>(null);
  const urlBootedRef = useRef(false);

  const syncUrlParams = useCallback(
    (
      q: string | null,
      nextCluster: 'mainnet-beta' | 'devnet',
      nextTab?: ResultTab,
      nextView?: AppView
    ) => {
      if (typeof window === 'undefined') return;
      const url = new URL(window.location.href);
      if (q) {
        url.searchParams.set('q', q);
        url.searchParams.set('cluster', nextCluster);
        if (nextTab) url.searchParams.set('tab', nextTab);
        url.searchParams.delete('view');
      } else {
        url.searchParams.delete('q');
        url.searchParams.delete('cluster');
        url.searchParams.delete('tab');
        if (nextView === 'watchdog' || nextView === 'firewall') {
          url.searchParams.set('view', nextView);
        } else {
          url.searchParams.delete('view');
        }
      }
      window.history.replaceState({}, '', url.toString());
    },
    []
  );

  // Global ⌘K / Ctrl+K shortcut to focus the search bar instantly (RugCheck x Linear UX)
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (view === 'result' && resultInputRef.current) {
          resultInputRef.current.focus();
          resultInputRef.current.select();
          return;
        }
        if (view !== 'home') {
          setView('home');
          syncUrlParams(null, cluster, undefined, 'home');
          setTimeout(() => {
            homeInputRef.current?.focus();
            homeInputRef.current?.select();
          }, 40);
        } else {
          homeInputRef.current?.focus();
          homeInputRef.current?.select();
        }
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [view, cluster, syncUrlParams]);

  const toggleFinding = useCallback((id: string) => {
    setExpandedFindingIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }, []);

  const inputBadge = useMemo(
    () => detectEnhancedInputBadge(searchInput, lang),
    [searchInput, lang]
  );

  // ---------------------------------------------------------------------------
  // 1. Live Omni Inspection (/api/omni)
  // ---------------------------------------------------------------------------
  const runOmni = useCallback(
    async (
      rawInput: string,
      opts?: {
        clusterOverride?: 'mainnet-beta' | 'devnet';
        profileOverride?: PolicyProfileId;
        label?: string;
        openTab?: ResultTab;
      }
    ) => {
      const cleaned = rawInput.trim();
      if (!cleaned) return;
      const targetCluster = opts?.clusterOverride ?? cluster;
      const targetProfile = opts?.profileOverride ?? policyProfileId;
      setSearchInput(cleaned);
      setCluster(targetCluster);
      setPolicyProfileId(targetProfile);
      setLoading(true);
      setLoadingLabel(
        opts?.label ??
          t('솔라나 온체인 바이트를 실시간 검증하고 있습니다…', 'Inspecting live Solana on-chain bytes…')
      );
      setLighthouseResult(null);
      setWalletScanSummary(null);
      setActiveNodeFilter(null);

      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 16000);
        const resp = await fetch('/api/omni', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            input: cleaned,
            cluster: targetCluster,
            policyProfileId: targetProfile,
          }),
        });
        clearTimeout(timer);
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);

        const nextTab = opts?.openTab ?? 'summary';
        const orderedFindings = sortFindingsByImpact(data.verdict?.findings ?? []);
        setVerdict(data.verdict);
        setEvidencePack(data.evidencePack);
        setServerPubKeys(data.serverPubKeys);
        setActiveSolanaTxBase64(data.detectedKind === 'solana-raw-base64' ? cleaned : null);
        // Auto-expand the #1 highest-impact finding for immediate scannability
        const firstId = orderedFindings[0]?.id;
        setExpandedFindingIds(firstId ? { [firstId]: true } : {});
        setView('result');
        setResultTab(nextTab);
        syncUrlParams(cleaned, targetCluster, nextTab);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
        setLoadingLabel('');
      }
    },
    [cluster, policyProfileId, syncUrlParams, t]
  );

  // VirusTotal-style Deep-Link Auto-Restore on page load (?q=...&cluster=...&tab=... or ?view=watchdog|firewall)
  useEffect(() => {
    if (urlBootedRef.current || typeof window === 'undefined') return;
    urlBootedRef.current = true;
    const params = new URLSearchParams(window.location.search);
    const q = params.get('q')?.trim();
    const viewParam = params.get('view');
    const c = params.get('cluster') === 'devnet' ? 'devnet' : 'mainnet-beta';
    const tabParam = params.get('tab');
    const tab: ResultTab =
      tabParam === 'graph' || tabParam === 'proof' ? tabParam : 'summary';
    if (q) {
      void runOmni(q, { clusterOverride: c, openTab: tab });
    } else if (viewParam === 'watchdog' || viewParam === 'firewall') {
      setView(viewParam);
    }
  }, [runOmni]);

  // ---------------------------------------------------------------------------
  // 2. Anchor IDL JSON Direct Audit (/api/inspect)
  // ---------------------------------------------------------------------------
  const runIdlAudit = useCallback(
    async (idlJson: Record<string, unknown>, label: string) => {
      setLoading(true);
      setLoadingLabel(label);
      setLighthouseResult(null);
      setWalletScanSummary(null);
      setActiveNodeFilter(null);
      try {
        const resp = await fetch('/api/inspect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chain: 'solana',
            policyProfileId: 'busan-sto-custody',
            displayedIntent: label,
            anchorIdl: idlJson,
          }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
        setVerdict(data.verdict);
        setEvidencePack(data.evidencePack);
        setServerPubKeys(data.serverPubKeys);
        const firstId = data.verdict?.findings?.[0]?.id;
        setExpandedFindingIds(firstId ? { [firstId]: true } : {});
        setView('result');
        setResultTab('summary');
      } catch (err) {
        toast.error(err instanceof Error ? err.message : String(err));
      } finally {
        setLoading(false);
        setLoadingLabel('');
      }
    },
    []
  );

  // ---------------------------------------------------------------------------
  // 3. Counterparty Address Poisoning Demo
  // ---------------------------------------------------------------------------
  const runAddressPoisoning = useCallback(() => {
    const profile = getPolicyProfile('retail-strict');
    const { verdict: localVerdict } = detectAddressPoisoningFromHistory(
      ADDRESS_POISONING_DEMO.walletAddress,
      ADDRESS_POISONING_DEMO.spoofedRecipient,
      ADDRESS_POISONING_DEMO.recentTransfers,
      profile
    );
    setVerdict(localVerdict);
    setWalletScanSummary(null);
    setLighthouseResult(null);
    setActiveNodeFilter(null);
    const firstId = localVerdict.findings?.[0]?.id;
    setExpandedFindingIds(firstId ? { [firstId]: true } : {});
    setSearchInput(ADDRESS_POISONING_DEMO.spoofedRecipient);
    setView('result');
    setResultTab('summary');
  }, []);

  // ---------------------------------------------------------------------------
  // 4. Connected Wallet Live Posture Scan (/api/wallet-scan)
  // ---------------------------------------------------------------------------
  const runWalletScan = useCallback(
    async (
      sessionToScan: ConnectedWalletSession,
      opts?: { demoWithDelegates?: boolean }
    ) => {
      setWalletScanning(true);
      setLoading(true);
      setLoadingLabel(
        t(
          '연결된 지갑의 소유권 · SPL/Token-2022 활성 위임(Delegate) · USD 노출액을 스캔 중…',
          'Scanning wallet owner integrity, SPL/Token-2022 active delegates & USD exposure…'
        )
      );
      setLighthouseResult(null);
      setActiveNodeFilter(null);
      const targetCluster = sessionToScan.clusterHint ?? cluster;
      setCluster(targetCluster);
      try {
        const resp = await fetch('/api/wallet-scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            walletAddress: sessionToScan.address,
            cluster: targetCluster,
            policyProfileId: 'retail-strict',
            ...(opts?.demoWithDelegates ? { demoWithDelegates: true } : {}),
          }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
        setWalletScanSummary(data.summary);
        setVerdict(data.verdict);
        setEvidencePack(data.evidencePack);
        setServerPubKeys(data.serverPubKeys);
        const firstId = data.verdict?.findings?.[0]?.id;
        setExpandedFindingIds(firstId ? { [firstId]: true } : {});
        setSearchInput(sessionToScan.address);
        setView('result');
        setResultTab('summary');
        const activeDelCount = Array.isArray(data.summary?.activeDelegates)
          ? data.summary.activeDelegates.length
          : 0;
        toast.success(
          t(
            `지갑 스캔 완료 (${data.summary.solBalance} SOL · 활성 위임 ${activeDelCount}건 · Token-2022 ${data.summary.scannedToken2022Mints.length}건)`,
            `Wallet scanned (${data.summary.solBalance} SOL · ${activeDelCount} active delegates · ${data.summary.scannedToken2022Mints.length} Token-2022 mints)`
          )
        );
      } catch (err) {
        toast.error(err instanceof Error ? err.message : String(err));
      } finally {
        setWalletScanning(false);
        setLoading(false);
        setLoadingLabel('');
      }
    },
    [cluster, t]
  );

  // ---------------------------------------------------------------------------
  // 5. Real Binary Lighthouse Guard TX Generation (/api/lighthouse)
  // ---------------------------------------------------------------------------
  async function handleGenerateLighthouse() {
    if (!verdict) return;
    setLighthouseLoading(true);
    try {
      const targetAccount =
        verdict.authorityChanges[0]?.targetAccount ?? LIVE_ADDRESSES.DRIFT_SQUADS_V4_PDA;
      const resp = await fetch('/api/lighthouse', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          solanaTxBase64: activeSolanaTxBase64 ?? undefined,
          targetAccount,
          expectedOwner: '11111111111111111111111111111111',
          minLamports: '1000000',
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error ?? `HTTP ${resp.status}`);
      setLighthouseResult(data);
      toast.success(
        t(
          '온체인 강제 차단 안전장치(Lighthouse 바이너리 가드)가 생성되었습니다.',
          'Binary Lighthouse assertion guard transaction generated.'
        )
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setLighthouseLoading(false);
    }
  }

  function handleCopyRefusal() {
    if (!verdict) return;
    const copy = getEconomicImpactCopy(verdict, lang);
    void navigator.clipboard.writeText(copy.headline);
    toast.success(t('판정 요약을 복사했습니다.', 'Copied verdict summary.'));
  }

  function handleCopyShareLink() {
    if (typeof window === 'undefined') return;
    void navigator.clipboard.writeText(window.location.href);
    toast.success(
      t(
        '현재 결과·탭 딥링크 URL을 복사했습니다.',
        'Copied shareable deep-link URL.'
      )
    );
  }

  const economicCopy = useMemo(
    () => (verdict ? getEconomicImpactCopy(verdict, lang) : null),
    [verdict, lang]
  );

  // Universal GoPlus-style FAIL · WARN · PASS counts for EVERY verdict
  const checklistCounts = useMemo(() => {
    if (!verdict) return { fail: 0, warn: 0, pass: 0, total: 0 };
    if (verdict.stoIssuanceChecklist) {
      const rows = verdict.stoIssuanceChecklist.rows;
      const fail = rows.filter((r) => r.status === 'FAIL').length;
      const warn = rows.filter((r) => r.status === 'WARN').length;
      const pass = rows.filter((r) => r.status === 'PASS').length;
      return { fail, warn, pass, total: rows.length };
    }
    const fail = verdict.findings.filter((f) => f.severity === 'CRITICAL').length;
    const warn = verdict.findings.filter(
      (f) => f.severity === 'HIGH' || f.severity === 'MEDIUM'
    ).length;
    const baselineChecks = 6;
    const pass = Math.max(0, baselineChecks - Math.min(baselineChecks, fail + warn));
    return { fail, warn, pass, total: fail + warn + pass };
  }, [verdict]);

  // Visual theme tokens for Hero Verdict Card (refined 3-tier surfaces, no neon slop)
  const verdictMeta = useMemo(() => {
    if (!verdict) return null;
    if (verdict.verdict === 'REJECT') {
      return {
        label: t('서명 금지 · 즉시 차단됨', 'DO NOT SIGN · BLOCKED'),
        cardCls: 'border-[#FF3B4E]/35 bg-[#0D1017] shadow-[inset_0_2px_0_0_#FF3B4E]',
        badgeCls: 'bg-[#FF3B4E] text-white',
        Icon: ShieldAlert,
      };
    }
    if (verdict.verdict === 'HOLD') {
      return {
        label: t('조건부 보류 · 검토 필요', 'HOLD · COMPLIANCE REVIEW'),
        cardCls: 'border-[#F5A623]/35 bg-[#0D1017] shadow-[inset_0_2px_0_0_#F5A623]',
        badgeCls: 'bg-[#F5A623] text-[#06070A]',
        Icon: AlertTriangle,
      };
    }
    return {
      label: t('안전 · 통과 가능', 'SAFE · ALLOWED'),
      cardCls: 'border-[#00C896]/35 bg-[#0D1017] shadow-[inset_0_2px_0_0_#00C896]',
      badgeCls: 'bg-[#00C896] text-[#06070A]',
      Icon: ShieldCheck,
    };
  }, [verdict, t]);

  const filteredTrace = useMemo(() => {
    if (!verdict) return [];
    if (!activeNodeFilter) return verdict.trace;
    const needle = activeNodeFilter.toLowerCase();
    return verdict.trace.filter(
      (step) =>
        step.program.toLowerCase().includes(needle) ||
        step.action.toLowerCase().includes(needle) ||
        step.detail.toLowerCase().includes(needle)
    );
  }, [verdict, activeNodeFilter]);

  const riskyHeldMintsCount = useMemo(() => {
    if (!walletScanSummary) return 0;
    return walletScanSummary.scannedToken2022Mints.filter((m) => m.verdict !== 'ALLOW').length;
  }, [walletScanSummary]);

  function navigateTo(next: 'home' | 'watchdog' | 'firewall') {
    setView(next);
    syncUrlParams(null, cluster, undefined, next);
  }

  return (
    <div className="min-h-screen bg-[#06070A] text-[#EDF2F7] flex flex-col">
      <WalletConnectModal
        open={walletModalOpen}
        onOpenChange={setWalletModalOpen}
        session={walletSession}
        onConnect={(nextSession) => {
          setWalletSession(nextSession);
          void runWalletScan(nextSession);
        }}
        onDisconnect={() => {
          setWalletSession(null);
          setWalletScanSummary(null);
          toast.info(t('지갑 연결이 해제되었습니다.', 'Wallet disconnected.'));
        }}
      />

      {/* ===================================================================== */}
      {/* ARKHAM-GRADE TOP TELEMETRY RIBBON + STICKY COMMAND HEADER             */}
      {/* ===================================================================== */}
      <div className="hidden md:block border-b border-[#1A202C] bg-[#06070A]">
        <div className="mx-auto flex h-7 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 font-mono-tight text-[10px] tracking-[0.08em] text-[#64748B]">
          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5 text-[#00D1FF] font-semibold">
              <span className="h-1.5 w-1.5 rounded-full bg-[#00C896]" />
              PROOFGATE INTEL TERMINAL
            </span>
            <span>ENGINE: 0 LLM · DETERMINISTIC</span>
            <span>C2SP PIN: <span className="text-[#94A3B8]">7f69799a…9033a</span></span>
          </div>
          <div className="flex items-center gap-4">
            <span>DEVNET ANCHOR: <span className="text-[#94A3B8]">SLOT 530,472,976</span></span>
            <span className="text-[#00C896]">NON-CUSTODIAL · MIT</span>
          </div>
        </div>
      </div>

      <header className="sticky top-0 z-30 border-b border-[#232B3A] bg-[#06070A]/95 backdrop-blur-md">
        <div className="mx-auto flex h-[52px] max-w-6xl items-center justify-between gap-3 px-4 sm:px-6">
          {/* Brand */}
          <button
            type="button"
            onClick={() => navigateTo('home')}
            className="flex items-center gap-2.5 text-left group shrink-0"
          >
            <div className="flex h-7 w-7 items-center justify-center rounded-[4px] bg-[#2563EB] text-white transition group-hover:bg-[#3B82F6]">
              <Shield className="h-4 w-4 stroke-[2.3]" />
            </div>
            <div className="flex items-center gap-2">
              <span className="ark-display text-[15px] font-bold tracking-[0.02em] text-white">PROOFGATE</span>
              <span className="rounded-[2px] border border-[#232B3A] bg-[#141923] px-1.5 py-0.5 font-mono-tight text-[10px] font-semibold text-[#00D1FF]">
                V2
              </span>
            </div>
          </button>

          {/* Desktop 4-Surface Navigation */}
          <nav
            aria-label="Primary surfaces"
            className="hidden lg:flex items-center gap-0.5 rounded-[4px] border border-[#232B3A] bg-[#0D1017] p-0.5"
          >
            <button
              type="button"
              onClick={() => navigateTo('home')}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[3px] px-3 py-1.5 text-xs font-medium transition',
                view === 'home' || view === 'result'
                  ? 'bg-[#1C2331] text-white border border-[#3B82F6]/40'
                  : 'text-[#94A3B8] border border-transparent hover:text-white'
              )}
            >
              <Search className="h-3.5 w-3.5 text-[#00D1FF]" />
              <span>{t('스캐너', 'Scanner')}</span>
            </button>
            <button
              type="button"
              onClick={() => navigateTo('watchdog')}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[3px] px-3 py-1.5 text-xs font-medium transition',
                view === 'watchdog'
                  ? 'bg-[#1C2331] text-white border border-[#F5A623]/40'
                  : 'text-[#94A3B8] border border-transparent hover:text-white'
              )}
            >
              <Radar className="h-3.5 w-3.5 text-[#F5A623]" />
              <span>{t('Squads 워치독', 'Squads Watchdog')}</span>
            </button>
            <button
              type="button"
              onClick={() => navigateTo('firewall')}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[3px] px-3 py-1.5 text-xs font-medium transition',
                view === 'firewall'
                  ? 'bg-[#1C2331] text-white border border-[#00C896]/40'
                  : 'text-[#94A3B8] border border-transparent hover:text-white'
              )}
            >
              <Cpu className="h-3.5 w-3.5 text-[#00C896]" />
              <span>{t('LiteSVM 방화벽', 'LiteSVM Firewall')}</span>
            </button>
            <a
              href="/phishing-demo"
              className="inline-flex items-center gap-1.5 rounded-[3px] border border-transparent px-3 py-1.5 text-xs font-medium text-[#94A3B8] transition hover:bg-[#141923] hover:text-white"
            >
              <Chrome className="h-3.5 w-3.5 text-[#FF3B4E]" />
              <span>{t('확장 피싱 체험', 'Phishing Demo')}</span>
            </a>
          </nav>

          {/* Right Utilities: Wallet Scan · Mainnet/Devnet · KO/EN */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setWalletModalOpen(true)}
              className={cn(
                'inline-flex items-center gap-1.5 rounded-[4px] border px-3 py-1.5 text-xs font-semibold transition',
                walletSession
                  ? 'border-[#00C896]/45 bg-[#00C896]/12 text-[#00C896] hover:bg-[#00C896]/20'
                  : 'border-[#3B82F6]/60 bg-[#2563EB] text-white hover:bg-[#3B82F6]'
              )}
            >
              <Wallet className="h-3.5 w-3.5" />
              {walletSession ? (
                <span className="font-mono-tight">
                  ● {truncateMiddle(walletSession.address, 4, 4)}
                </span>
              ) : (
                <span>{t('내 지갑 스캔', 'Scan Wallet')}</span>
              )}
            </button>

            <div className="hidden sm:flex items-center rounded-[4px] border border-[#232B3A] bg-[#0D1017] p-0.5 font-mono-tight text-[10.5px]">
              {(['mainnet-beta', 'devnet'] as const).map((c) => (
                <button
                  key={c}
                  type="button"
                  onClick={() => setCluster(c)}
                  className={cn(
                    'rounded-[3px] px-2 py-1 transition',
                    cluster === c
                      ? 'bg-[#1C2331] font-semibold text-white'
                      : 'text-[#64748B] hover:text-[#94A3B8]'
                  )}
                >
                  {c === 'mainnet-beta' ? t('메인넷', 'MAINNET') : t('데브넷', 'DEVNET')}
                </button>
              ))}
            </div>

            <div className="flex items-center rounded-[4px] border border-[#232B3A] bg-[#0D1017] p-0.5 font-mono-tight text-[10.5px]">
              <Globe className="mx-1.5 h-3 w-3 text-[#64748B] hidden sm:block" />
              <button
                type="button"
                onClick={() => setLang('ko')}
                className={cn(
                  'rounded-[3px] px-2 py-1 transition',
                  lang === 'ko'
                    ? 'bg-[#EDF2F7] font-bold text-[#06070A]'
                    : 'text-[#94A3B8] hover:text-white'
                )}
              >
                KO
              </button>
              <button
                type="button"
                onClick={() => setLang('en')}
                className={cn(
                  'rounded-[3px] px-2 py-1 transition',
                  lang === 'en'
                    ? 'bg-[#EDF2F7] font-bold text-[#06070A]'
                    : 'text-[#94A3B8] hover:text-white'
                )}
              >
                EN
              </button>
            </div>
          </div>
        </div>

        {/* Mobile & Tablet Compact 4-Surface Nav Bar (4-col equal grid — zero edge clipping on 390px) */}
        <div className="lg:hidden border-t border-[#1A202C] bg-[#06070A]/95">
          <div className="mx-auto grid max-w-6xl grid-cols-4 gap-1.5 px-3 py-2">
            <button
              type="button"
              onClick={() => navigateTo('home')}
              className={cn(
                'inline-flex items-center justify-center gap-1 rounded-[4px] border px-1.5 py-1.5 text-[11px] font-medium transition',
                view === 'home' || view === 'result'
                  ? 'border-[#3B82F6]/50 bg-[#141923] text-white'
                  : 'border-[#1A202C] bg-[#0D1017] text-[#94A3B8]'
              )}
            >
              <Search className="h-3 w-3 shrink-0 text-[#00D1FF]" />
              <span className="truncate">{t('스캐너', 'Scan')}</span>
            </button>
            <button
              type="button"
              onClick={() => navigateTo('watchdog')}
              className={cn(
                'inline-flex items-center justify-center gap-1 rounded-[4px] border px-1.5 py-1.5 text-[11px] font-medium transition',
                view === 'watchdog'
                  ? 'border-[#F5A623]/50 bg-[#141923] text-white'
                  : 'border-[#1A202C] bg-[#0D1017] text-[#94A3B8]'
              )}
            >
              <Radar className="h-3 w-3 shrink-0 text-[#F5A623]" />
              <span className="truncate">{t('워치독', 'Watch')}</span>
            </button>
            <button
              type="button"
              onClick={() => navigateTo('firewall')}
              className={cn(
                'inline-flex items-center justify-center gap-1 rounded-[4px] border px-1.5 py-1.5 text-[11px] font-medium transition',
                view === 'firewall'
                  ? 'border-[#00C896]/50 bg-[#141923] text-white'
                  : 'border-[#1A202C] bg-[#0D1017] text-[#94A3B8]'
              )}
            >
              <Cpu className="h-3 w-3 shrink-0 text-[#00C896]" />
              <span className="truncate">{t('방화벽', 'Firewall')}</span>
            </button>
            <a
              href="/phishing-demo"
              className="inline-flex items-center justify-center gap-1 rounded-[4px] border border-[#1A202C] bg-[#0D1017] px-1.5 py-1.5 text-[11px] font-medium text-[#94A3B8] hover:text-white"
            >
              <Chrome className="h-3 w-3 shrink-0 text-[#FF3B4E]" />
              <span className="truncate">{t('피싱 체험', 'Phish')}</span>
            </a>
          </div>
        </div>
      </header>

      {/* Loading Progress Strip */}
      {loading && (
        <div className="border-b border-[#00D1FF]/30 bg-[#0D1017] px-4 py-2 text-center font-mono-tight text-xs text-[#00D1FF]">
          <span className="inline-flex items-center gap-2">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#00D1FF]" />
            {loadingLabel || t('검증 중…', 'Inspecting…')}
          </span>
        </div>
      )}

      {/* ===================================================================== */}
      {/* STEP 1: ARKHAM INTELLIGENCE SEARCH-FIRST HOME VIEW                    */}
      {/* ===================================================================== */}
      {view === 'home' && (
        <main className="ark-grid-bg flex w-full flex-1 flex-col justify-center px-4 py-10 sm:px-6 sm:py-12">
          <div className="mx-auto w-full max-w-5xl">
          {/* Hero Heading */}
          <div className="mx-auto max-w-3xl text-center">
            <div className="inline-flex items-center gap-2 rounded-[3px] border border-[#232B3A] bg-[#0D1017] px-3 py-1 font-mono-tight text-[11px] text-[#94A3B8]">
              <span className="h-1.5 w-1.5 rounded-full bg-[#00C896]" />
              {t(
                '비수탁 솔라나 실행 전 정책 방화벽 × C2SP · RFC 9162 감사 블랙박스 (100% MIT · LLM 0회)',
                'NON-CUSTODIAL SOLANA PRE-EXECUTION FIREWALL × C2SP / RFC 9162 BLACK-BOX (MIT · 0 LLM)'
              )}
            </div>

            <h1 className="ark-display mt-5 text-[26px] leading-[1.22] font-bold tracking-tight text-white sm:text-[46px] sm:leading-[1.14]">
              {t(
                '실행 직전에 강제 차단하고,',
                'Block Before Execution,'
              )}
              <br />
              <span className="text-[#00D1FF]">
                {t('운영자도 못 고치는 증거로 봉인합니다', 'Seal Every Decision in a Tamper-Evident Black Box')}
              </span>
            </h1>

            <p className="mx-auto mt-4 max-w-2xl text-sm leading-relaxed text-[#94A3B8] sm:text-[15px]">
              {t(
                'Squads 멀티시그·AI 결제 에이전트·Token-2022 거래를 로컬에서 사전 차단하고, 어떤 서명 정책으로 무엇을 왜 막았는지 이중 키 서명과 RFC 9162 머클 트리·Solana 온체인 앵커로 제3자가 서버 없이 검증합니다.',
                'Enforces Admin-signed policies locally across Squads v4, AI agent RPCs, and Token-2022 mints — sealing every allow/block decision in a dual-key C2SP / RFC 9162 audit black box verifiable offline.'
              )}
            </p>
          </div>

          {/* Single Hero Search Bar (Arkham Intelligence Command Query Pattern) */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runOmni(searchInput);
            }}
            className="mx-auto mt-8 flex w-full max-w-3xl items-center gap-2 rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-1.5 transition focus-within:border-[#3B82F6] focus-within:bg-[#141923]"
          >
            <Search className="ml-2.5 h-4 w-4 shrink-0 text-[#64748B]" />
            <input
              ref={homeInputRef}
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder={t(
                'Squads PDA · Token-2022 민트 · Base64 TX · Anchor IDL · 솔스캔 URL 붙여넣기…',
                'Paste Squads PDA · Token-2022 Mint · Base64 TX · Anchor IDL · Solscan URL…'
              )}
              className="min-w-0 flex-1 bg-transparent py-2 font-mono-tight text-[13px] text-white placeholder:text-[#64748B] focus:outline-none"
            />
            {inputBadge ? (
              <span className="hidden sm:inline-flex shrink-0 items-center rounded-[3px] border border-[#00D1FF]/35 bg-[#00D1FF]/10 px-2 py-1 font-mono-tight text-[10.5px] font-semibold text-[#00D1FF]">
                {inputBadge}
              </span>
            ) : (
              <kbd className="hidden sm:inline-flex shrink-0 items-center rounded-[3px] border border-[#232B3A] bg-[#141923] px-2 py-1 font-mono-tight text-[10.5px] text-[#94A3B8]">
                ⌘K
              </kbd>
            )}
            <button
              type="submit"
              disabled={loading || !searchInput.trim()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-[4px] bg-[#2563EB] px-5 py-2 font-mono-tight text-xs font-bold tracking-wider uppercase text-white transition hover:bg-[#3B82F6] disabled:opacity-35"
            >
              {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
              {t('검사하기', 'INSPECT')}
            </button>
          </form>

          {/* 3 Crisp One-Click Live On-Chain Scenario Cards (Arkham Modular Intelligence Tiles) */}
          <div className="mt-9">
            <div className="mb-3 flex items-center justify-between border-b border-[#1A202C] pb-2">
              <span className="ark-kicker">
                {t('LIVE ON-CHAIN INTELLIGENCE CASES // 1-CLICK INSPECT', 'LIVE ON-CHAIN INTELLIGENCE CASES // 1-CLICK INSPECT')}
              </span>
              <span className="hidden sm:inline font-mono-tight text-[10px] text-[#64748B]">
                {t('지갑 연결 없이 실제 솔라나 데이터로 즉시 체험', 'Zero wallet required · live Solana data')}
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {/* Card 1: Drift $285M Real Exploit Block */}
              <button
                type="button"
                disabled={loading}
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.DRIFT_SQUADS_V4_PDA, {
                    clusterOverride: 'mainnet-beta',
                    profileOverride: 'institutional-multisig',
                    label: t(
                      '실제 솔라나 메인넷 Drift $285M 멀티시그 제안(PDA)을 해부 중…',
                      'Decoding live Solana Mainnet Drift $285M Squads v4 PDA…'
                    ),
                  })
                }
                className="group flex flex-col justify-between rounded-[6px] border border-[#232B3A] border-t-2 border-t-[#FF3B4E] bg-[#0D1017] p-5 text-left transition hover:border-[#FF3B4E]/60 hover:bg-[#141923]"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-[2px] border border-[#FF3B4E]/35 bg-[#FF3B4E]/10 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-[#FF3B4E]">
                      <ShieldAlert className="h-3 w-3" />
                      {t('실제 해킹 차단', 'REAL EXPLOIT')}
                    </span>
                    <span className="font-mono-tight text-[10px] font-medium text-[#64748B]">
                      MAINNET // PDA
                    </span>
                  </div>
                  <h2 className="ark-display mt-3.5 text-[15px] font-bold tracking-tight text-white">
                    {t('Drift $285M 해킹 차단', 'Drift $285M Takeover Block')}
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
                    {t(
                      '지갑 화면엔 $0 변화로 보이지만, 실제 메인넷 멀티시그 제안 내부에 숨겨진 관리자 탈취 명령을 1ms 만에 적발합니다.',
                      'Wallet shows $0 delta, yet live Mainnet Borsh decoding catches the hidden admin takeover in 1ms.'
                    )}
                  </p>
                </div>
                <div className="mt-4 flex items-center justify-between border-t border-[#1A202C] pt-3 font-mono-tight text-[11px] font-semibold text-[#FF3B4E]">
                  <span>{t('실제 메인넷 PDA 검사', 'INSPECT MAINNET PDA')}</span>
                  <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                </div>
              </button>

              {/* Card 2: Busan STO Renouncement Theatre vs Regulated PYUSD */}
              <button
                type="button"
                disabled={loading}
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.DEVNET_RENOUNCEMENT_STO_MINT, {
                    clusterOverride: 'devnet',
                    profileOverride: 'busan-sto-custody',
                    label: t(
                      '실제 Devnet 위장 포기 STO 민트(8V5X…NuiJ)를 검사 중…',
                      'Auditing live Devnet Renouncement-Theatre STO mint (8V5X…NuiJ)…'
                    ),
                  })
                }
                className="group flex flex-col justify-between rounded-[6px] border border-[#232B3A] border-t-2 border-t-[#F5A623] bg-[#0D1017] p-5 text-left transition hover:border-[#F5A623]/60 hover:bg-[#141923]"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-[2px] border border-[#F5A623]/35 bg-[#F5A623]/10 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-[#F5A623]">
                      <Scale className="h-3 w-3" />
                      {t('부산 STO 상장 심사', 'TOKEN-2022 AUDIT')}
                    </span>
                    <span className="font-mono-tight text-[10px] font-medium text-[#64748B]">
                      DEVNET · MAINNET
                    </span>
                  </div>
                  <h2 className="ark-display mt-3.5 text-[15px] font-bold tracking-tight text-white">
                    {t('부산 STO 위장 포기 vs PYUSD', 'Disguised Mint vs PYUSD')}
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
                    {t(
                      '발행·동결권 포기 뒤에 숨은 영구 압류 권한을 잡아내고, 공식 규제 발행사(Paxos PYUSD)는 오탐 없이 구분합니다.',
                      'Catches hidden PermanentDelegate traps behind revoked Mint/Freeze while verifying Paxos PYUSD with 0% FPR.'
                    )}
                  </p>
                </div>
                <div className="mt-4 flex items-center justify-between border-t border-[#1A202C] pt-3 font-mono-tight text-[11px] font-semibold text-[#F5A623]">
                  <span>{t('STO 체크리스트 감사', 'RUN T22 CHECKLIST')}</span>
                  <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                </div>
              </button>

              {/* Card 3: My Wallet Scan & LiteSVM Firewall */}
              <button
                type="button"
                disabled={loading}
                onClick={() => navigateTo('firewall')}
                className="group flex flex-col justify-between rounded-[6px] border border-[#232B3A] border-t-2 border-t-[#00C896] bg-[#0D1017] p-5 text-left transition hover:border-[#00C896]/60 hover:bg-[#141923]"
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-[2px] border border-[#00C896]/35 bg-[#00C896]/10 px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-[#00C896]">
                      <Cpu className="h-3 w-3" />
                      {t('LiteSVM 방화벽', 'LITESVM FIREWALL')}
                    </span>
                    <span className="font-mono-tight text-[10px] font-medium text-[#64748B]">
                      RPC -32002 / -32003
                    </span>
                  </div>
                  <h2 className="ark-display mt-3.5 text-[15px] font-bold tracking-tight text-white">
                    {t('내 지갑 & LiteSVM 방화벽', 'Wallet Scan & LiteSVM Firewall')}
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
                    {t(
                      'Phantom 지갑 권한 스캔과 AI 에이전트 무단 송금을 LiteSVM 포크 시뮬레이션 + JSON-RPC -32002/-32003으로 실행 전 차단합니다.',
                      'Read-only wallet posture scan + drop-in LiteSVM fork JSON-RPC firewall blocking agent drains.'
                    )}
                  </p>
                </div>
                <div className="mt-4 flex items-center justify-between border-t border-[#1A202C] pt-3 font-mono-tight text-[11px] font-semibold text-[#00C896]">
                  <span>{t('방화벽 · 지갑 스캔 열기', 'OPEN FIREWALL & SCAN')}</span>
                  <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                </div>
              </button>
            </div>
          </div>

          {/* 2-Column Compact Product Strip: Chrome Extension MV3 & Squads Watchdog */}
          <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
            <a
              href="/phishing-demo"
              className="group flex items-center justify-between gap-4 rounded-[6px] border border-[#232B3A] bg-[#0D1017] px-5 py-4 transition hover:border-[#FF3B4E]/50 hover:bg-[#141923]"
            >
              <div className="flex items-start gap-3.5 min-w-0">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] border border-[#FF3B4E]/30 bg-[#FF3B4E]/10 text-[#FF3B4E]">
                  <Chrome className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold text-white">
                      {t('Chrome Extension MV3 서명 직전 차단', 'Chrome Extension MV3 Pre-Sign Blocker')}
                    </span>
                    <span className="rounded-[2px] border border-[#FF3B4E]/30 bg-[#FF3B4E]/10 px-1.5 py-0.5 font-mono-tight text-[10px] font-semibold text-[#FF3B4E]">
                      LIVE SANDBOX
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
                    {t(
                      '실제 에어드랍 피싱 사이트에서 지갑 팝업 직전에 $0 소유권 탈취와 6종 토큰 스윕을 차단하는 체험입니다.',
                      'Live phishing dApp sandbox testing window.solana.signTransaction interception before Phantom opens.'
                    )}
                  </p>
                </div>
              </div>
              <ArrowUpRight className="h-4 w-4 shrink-0 text-[#64748B] transition group-hover:text-[#FF3B4E] group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
            </a>

            <button
              type="button"
              onClick={() => navigateTo('watchdog')}
              className="group flex items-center justify-between gap-4 rounded-[6px] border border-[#232B3A] bg-[#0D1017] px-5 py-4 text-left transition hover:border-[#F5A623]/50 hover:bg-[#141923]"
            >
              <div className="flex items-start gap-3.5 min-w-0">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[4px] border border-[#F5A623]/30 bg-[#F5A623]/10 text-[#F5A623]">
                  <Radar className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-bold text-white">
                      {t(
                        'Squads v4 멀티시그 워치독 & 서명 경보',
                        'Squads v4 Multisig Watchdog & Signed Alerts'
                      )}
                    </span>
                    <span className="rounded bg-amber-500/15 px-1.5 py-0.5 font-mono-tight text-[10px] font-semibold text-amber-300">
                      SLACK · DISCORD · TG
                    </span>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-400">
                    {t(
                      '거버넌스 자세(Timelock 0초)와 페이로드 공격(update_admin)을 분리해 웹훅 테스트·일일 스냅샷(실시간 1초 감시는 CLI WebSocket 데몬)을 제공합니다.',
                      'Separates governance posture (0s timelock) from payload attacks (update_admin) with webhook testing, daily snapshots, and a ~1s CLI WebSocket daemon.'
                    )}
                  </p>
                </div>
              </div>
              <ArrowRight className="h-4 w-4 shrink-0 text-slate-500 transition group-hover:text-amber-300 group-hover:translate-x-0.5" />
            </button>
          </div>

          {/* Calm 3-Item Arkham Trust Footer */}
          <div className="mt-9 flex flex-wrap items-center justify-center gap-x-6 gap-y-2 border-t border-[#1A202C] pt-5 font-mono-tight text-[11px] text-[#64748B]">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-[#00C896]" />
              {t('100% 비수탁 (개인키·서명 요구 없음)', '100% NON-CUSTODIAL (ZERO KEYS)')}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-[#00C896]" />
              {t(
                '결정론 규칙 + LiteSVM 포크 시뮬레이션 · AI 환각 0%',
                'DETERMINISTIC + LITESVM FORK · 0 LLM'
              )}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-[#00D1FF]" />
              {t('운영자도 속일 수 없는 C2SP · RFC 9162 온체인 증명', 'TAMPER-EVIDENT C2SP · RFC 9162 PROOF')}
            </span>
          </div>
          </div>
        </main>
      )}

      {/* ===================================================================== */}
      {/* STEP 2A: RESULT VIEW (POCKET UNIVERSE × BLOWFISH × GOPLUS × VT)       */}
      {/* ===================================================================== */}
      {view === 'result' && verdict && verdictMeta && (
        <main className="mx-auto w-full max-w-5xl flex-1 space-y-5 px-4 py-6 sm:px-6">
          {/* Top Bar: Home + Compact ⌘K Search + Clean Case Switcher */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => navigateTo('home')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#0D1017] px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-white/[0.18] hover:bg-[#141923] hover:text-white"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                {t('처음으로', 'Home')}
              </button>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runOmni(searchInput);
                }}
                className="flex min-w-[240px] flex-1 items-center gap-2 rounded-lg border border-[#2D3748] bg-[#0D1017] px-3 py-1.5 transition focus-within:border-cyan-400/50"
              >
                <Search className="h-4 w-4 shrink-0 text-slate-500" />
                <input
                  ref={resultInputRef}
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder={t(
                    '다른 주소 · Solscan 링크 · 민트 붙여넣기…',
                    'Paste another address, Solscan URL, or mint…'
                  )}
                  className="min-w-0 flex-1 bg-transparent font-mono-tight text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none"
                />
                {inputBadge && (
                  <span className="hidden md:inline-flex rounded border border-cyan-500/25 bg-cyan-500/10 px-1.5 py-0.5 font-mono-tight text-[10px] text-cyan-300">
                    {inputBadge}
                  </span>
                )}
                <kbd className="hidden sm:inline-flex rounded border border-[#232B3A] bg-[#141923] px-1.5 py-0.5 font-mono-tight text-[10px] text-slate-500">
                  ⌘K
                </kbd>
                <button
                  type="submit"
                  disabled={loading || !searchInput.trim()}
                  className="rounded-md bg-white px-3 py-1 text-xs font-bold text-[#07090E] transition hover:bg-slate-200 disabled:opacity-40"
                >
                  {t('검사', 'Check')}
                </button>
              </form>
            </div>

            {/* Clean Quick Comparison Bar */}
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="mr-1 text-[11px] font-medium text-slate-500">
                {t('사례 빠른 전환:', 'Switch live case:')}
              </span>
              <button
                type="button"
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.DRIFT_SQUADS_V4_PDA, {
                    clusterOverride: 'mainnet-beta',
                    profileOverride: 'institutional-multisig',
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-200 transition hover:border-red-500/40 hover:bg-[#141923]"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-red-500" />
                {t('Drift $285M 해킹', 'Drift $285M Hack')}
              </button>
              <button
                type="button"
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.DEVNET_RENOUNCEMENT_STO_MINT, {
                    clusterOverride: 'devnet',
                    profileOverride: 'busan-sto-custody',
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-200 transition hover:border-red-500/40 hover:bg-[#141923]"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-red-500" />
                {t('Devnet 위장 STO', 'Devnet Fake STO')}
              </button>
              <button
                type="button"
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.PAXOS_PYUSD_MINT, {
                    clusterOverride: 'mainnet-beta',
                    profileOverride: 'busan-sto-custody',
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-200 transition hover:border-amber-500/40 hover:bg-[#141923]"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                {t('공식 PYUSD (보류)', 'Regulated PYUSD')}
              </button>
              <button
                type="button"
                onClick={() =>
                  void runOmni(LIVE_ADDRESSES.CIRCLE_USDC_MINT, {
                    clusterOverride: 'mainnet-beta',
                    profileOverride: 'busan-sto-custody',
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-200 transition hover:border-emerald-500/40 hover:bg-[#141923]"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                {t('안전 USDC (통과)', 'Clean USDC')}
              </button>
              <button
                type="button"
                onClick={runAddressPoisoning}
                className="rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-white/[0.18] hover:bg-[#141923]"
              >
                {t('주소 오염 피싱', 'Address Poisoning')}
              </button>
              <button
                type="button"
                onClick={() =>
                  void runIdlAudit(
                    VULNERABLE_ANCHOR_IDL,
                    t('취약한 Anchor 컨트랙트 감사', 'Vulnerable Anchor IDL Audit')
                  )
                }
                className="rounded-lg border border-[#232B3A] bg-[#0D1017] px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-white/[0.18] hover:bg-[#141923]"
              >
                {t('취약 컨트랙트 감사', 'Anchor IDL Audit')}
              </button>
            </div>
          </div>

          {/* ================================================================= */}
          {/* HERO VERDICT CARD (RUGCHECK GAUGE + POCKET UNIVERSE + VM DIFF)    */}
          {/* ================================================================= */}
          <section className={cn('rounded-[6px] border p-5 sm:p-6', verdictMeta.cardCls)}>
            <div className="flex flex-col justify-between gap-5 sm:flex-row sm:items-start">
              <div className="space-y-3 min-w-0 flex-1">
                {/* Severity & Verification Badges */}
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold tracking-tight',
                      verdictMeta.badgeCls
                    )}
                  >
                    <verdictMeta.Icon className="h-3.5 w-3.5" />
                    {verdictMeta.label}
                  </span>

                  <span className="rounded-full border border-white/[0.09] bg-[#06070A] px-2.5 py-1 font-mono-tight text-[11px] text-slate-300">
                    {verdict.latencyMs.toFixed(2)}ms · {t('결정론 · AI 환각 0%', 'Deterministic · 0 LLM')}
                  </span>

                  {verdict.token2022Report?.declaredIssuerMatch?.keyMatchesPublished && (
                    <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-300">
                      <CheckCircle2 className="h-3 w-3" />
                      {verdict.token2022Report.declaredIssuerMatch.issuer}{' '}
                      {t('공시 키 확인 ✓', 'Verified Key ✓')}
                    </span>
                  )}

                  {verdict.actionableSummary?.explorerUrl && (
                    <a
                      href={verdict.actionableSummary.explorerUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded-full border border-white/[0.09] bg-[#06070A] px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-white/25 hover:text-white"
                    >
                      Solscan <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>

                {/* Pure Plain-Language Economic Impact Headline */}
                <h2 className="text-xl font-bold leading-snug tracking-tight text-white sm:text-2xl">
                  {economicCopy?.headline}
                </h2>

                {/* Pocket Universe 2-Column Strip: What You Lose vs What You Receive */}
                {economicCopy && (
                  <div className="grid grid-cols-1 gap-2.5 pt-1 md:grid-cols-2">
                    <div
                      className={cn(
                        'rounded-[6px] border px-4 py-3',
                        verdict.verdict === 'REJECT'
                          ? 'border-red-500/30 bg-red-500/[0.07]'
                          : verdict.verdict === 'HOLD'
                            ? 'border-amber-500/30 bg-amber-500/[0.07]'
                            : 'border-emerald-500/30 bg-emerald-500/[0.07]'
                      )}
                    >
                      <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-400">
                        <TrendingDown
                          className={cn(
                            'h-3.5 w-3.5',
                            verdict.verdict === 'REJECT'
                              ? 'text-red-400'
                              : verdict.verdict === 'HOLD'
                                ? 'text-amber-400'
                                : 'text-emerald-400'
                          )}
                        />
                        {t('잃는 것 · 위험 노출', 'WHAT YOU LOSE / RISK')}
                      </div>
                      <div className="mt-1 text-[13px] font-bold leading-snug text-white">
                        {economicCopy.youLose}
                      </div>
                    </div>

                    <div className="rounded-[6px] border border-[#232B3A] bg-[#141923] px-4 py-3">
                      <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-400">
                        <TrendingUp className="h-3.5 w-3.5 text-cyan-400" />
                        {t('얻는 것 · 보상', 'WHAT YOU RECEIVE')}
                      </div>
                      <div className="mt-1 text-[13px] font-semibold leading-snug text-slate-200">
                        {economicCopy.youReceive}
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {/* Precision Radial Risk Gauge */}
              <RiskScoreGauge score={verdict.riskScore} verdict={verdict.verdict} lang={lang} />
            </div>

            {/* Live VM Simulation Pre/Post State Diff Card */}
            <SimulationStateDiffCard verdict={verdict} lang={lang} />

            {/* Clean Action Row */}
            <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-[#1E2635] pt-4">
              {verdict.verdict === 'REJECT' && !verdict.token2022Report && !verdict.anchorIdlReport && (
                <button
                  type="button"
                  disabled={lighthouseLoading}
                  onClick={() => void handleGenerateLighthouse()}
                  className="inline-flex items-center gap-2 rounded-lg bg-white px-4 py-2 text-xs font-bold text-[#07090E] transition hover:bg-slate-200 disabled:opacity-50"
                >
                  {lighthouseLoading ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="h-3.5 w-3.5" />
                  )}
                  {t(
                    '온체인 강제 차단 안전장치(Lighthouse) 생성',
                    'Generate Binary Lighthouse Guard TX'
                  )}
                </button>
              )}

              <button
                type="button"
                onClick={handleCopyRefusal}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#2D3748] bg-[#141923] px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-white/25 hover:text-white"
              >
                <Copy className="h-3.5 w-3.5" />
                {t('판정 요약 복사', 'Copy Summary')}
              </button>

              <button
                type="button"
                onClick={handleCopyShareLink}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#2D3748] bg-[#141923] px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-white/25 hover:text-white"
              >
                <Link2 className="h-3.5 w-3.5" />
                {t('결과 URL 복사', 'Copy Deep-Link')}
              </button>

              <button
                type="button"
                onClick={() => {
                  setResultTab('proof');
                  if (searchInput.trim()) syncUrlParams(searchInput.trim(), cluster, 'proof');
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
              >
                <Fingerprint className="h-3.5 w-3.5" />
                {t('RFC 6962 위변조 증명 · DB 변조 체험 →', 'Tamper-Proof Receipt & Test →')}
              </button>
            </div>

            {/* Expandable Lighthouse Guard Binary Output */}
            {lighthouseResult && (
              <div className="mt-4 rounded-[6px] border border-amber-500/30 bg-[#06070A] p-3.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-amber-300">
                    ✓{' '}
                    {t(
                      '바이너리 Lighthouse AssertAccountInfo 가드 트랜잭션 생성 완료',
                      'Binary Lighthouse Guard Instruction Ready'
                    )}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(lighthouseResult.guardedTxBase64);
                      toast.success(t('가드 트랜잭션 Base64를 복사했습니다.', 'Copied guarded TX Base64.'));
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-[#334155] bg-[#141923] px-2.5 py-1 text-[11px] text-white hover:border-white/25"
                  >
                    <Copy className="h-3 w-3" /> {t('Base64 복사', 'Copy TX')}
                  </button>
                </div>
                <div className="mt-2 font-mono-tight text-[11px] text-slate-400 break-all">
                  Owner Guard Hex:{' '}
                  <span className="text-amber-200">{lighthouseResult.ownerAssertionHex}</span>
                </div>
              </div>
            )}
          </section>

          {/* ================================================================= */}
          {/* VIRUSTOTAL-STYLE 3-TAB PROGRESSIVE DISCLOSURE                     */}
          {/* ================================================================= */}
          <Tabs.Root
            value={resultTab}
            onValueChange={(v) => {
              const next = v as ResultTab;
              setResultTab(next);
              if (searchInput.trim()) syncUrlParams(searchInput.trim(), cluster, next);
            }}
            className="space-y-4"
          >
            <Tabs.List className="grid grid-cols-3 gap-1.5 rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-1.5">
              <Tabs.Trigger
                value="summary"
                className="flex items-center justify-center gap-2 rounded-lg px-2.5 py-2.5 text-xs font-semibold text-slate-400 transition hover:text-slate-200 data-[state=active]:bg-white data-[state=active]:text-[#07090E]"
              >
                <ShieldCheck className="h-4 w-4 shrink-0" />
                <span className="truncate">{t('쉬운 분석 요약', 'Easy Summary')}</span>
              </Tabs.Trigger>
              <Tabs.Trigger
                value="graph"
                className="flex items-center justify-center gap-2 rounded-lg px-2.5 py-2.5 text-xs font-semibold text-slate-400 transition hover:text-slate-200 data-[state=active]:bg-white data-[state=active]:text-[#07090E]"
              >
                <Network className="h-4 w-4 shrink-0" />
                <span className="truncate">{t('권한 추적 · 상세', 'Authority & Trace')}</span>
              </Tabs.Trigger>
              <Tabs.Trigger
                value="proof"
                className="flex items-center justify-center gap-2 rounded-lg px-2.5 py-2.5 text-xs font-semibold text-slate-400 transition hover:text-slate-200 data-[state=active]:bg-cyan-400 data-[state=active]:text-[#07090E]"
              >
                <Fingerprint className="h-4 w-4 shrink-0" />
                <span className="truncate">{t('위변조 증명 RFC 6962', 'Tamper Proof RFC 6962')}</span>
              </Tabs.Trigger>
            </Tabs.List>

            {/* ------------------------------------------------------------- */}
            {/* TAB 1: GOPLUS COUNTER + BLOWFISH DIFF + RUGCHECK ACCORDION    */}
            {/* ------------------------------------------------------------- */}
            <Tabs.Content value="summary" className="space-y-4">
              {/* 1. GoPlus-Style FAIL · WARN · PASS Checklist Summary Bar */}
              <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Activity className="h-4 w-4 text-cyan-400" />
                    <span className="text-xs font-bold text-white">
                      {t('보안 검증 체크리스트 요약', 'Security Checklist Summary')}
                    </span>
                    <span className="text-[11px] text-slate-500">
                      {t('규칙 기반 결정론적 전수 검사', 'Deterministic rule audit')}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 font-mono-tight text-xs">
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/30 bg-red-500/10 px-2.5 py-1 font-bold text-red-300">
                      <XCircle className="h-3.5 w-3.5" />
                      {t('차단', 'FAIL')} {checklistCounts.fail}
                    </span>
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 font-bold text-amber-300">
                      <AlertTriangle className="h-3.5 w-3.5" />
                      {t('주의', 'WARN')} {checklistCounts.warn}
                    </span>
                    <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-bold text-emerald-300">
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      {t('통과', 'PASS')} {checklistCounts.pass}
                    </span>
                  </div>
                </div>

                {/* Proportional Segmented Bar */}
                {checklistCounts.total > 0 && (
                  <div className="mt-3 flex h-1.5 w-full overflow-hidden rounded-full bg-[#141923]">
                    {checklistCounts.fail > 0 && (
                      <div
                        style={{ width: `${(checklistCounts.fail / checklistCounts.total) * 100}%` }}
                        className="bg-[#F05252]"
                      />
                    )}
                    {checklistCounts.warn > 0 && (
                      <div
                        style={{ width: `${(checklistCounts.warn / checklistCounts.total) * 100}%` }}
                        className="bg-[#F5A623]"
                      />
                    )}
                    {checklistCounts.pass > 0 && (
                      <div
                        style={{ width: `${(checklistCounts.pass / checklistCounts.total) * 100}%` }}
                        className="bg-emerald-500"
                      />
                    )}
                  </div>
                )}
              </div>

              {/* 1B. Blockaid 3-Axis Orthogonal Exposure Strip + Anchorage VisualSign Clear-Sign Manifest */}
              {(verdict.exposure || verdict.clearSign) && (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {verdict.exposure && (
                    <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-bold text-white">
                          <Layers className="h-3.5 w-3.5 text-cyan-400" />
                          <span>{t('3축 직교 위험 노출 요약 (자산 · 권한 · 위임)', '3-Axis Exposure Summary (Assets · Auth · Approvals)')}</span>
                        </div>
                        {verdict.exposure.zeroDeltaAuthorityTrap && (
                          <span className="rounded-full border border-red-500/45 bg-red-500/15 px-2.5 py-0.5 font-mono-tight text-[10px] font-bold text-red-200">
                            {t('$0 잔액 변화 · 권한 탈취 함정', '$0 BALANCE DELTA · AUTHORITY TRAP')}
                          </span>
                        )}
                      </div>
                      <div className="grid grid-cols-3 gap-2 font-mono-tight">
                        <div className="rounded-lg border border-[#1E2635] bg-[#06070A] p-2.5">
                          <div className="text-[10px] text-slate-500">{t('잔액 변동', 'Balance Diffs')}</div>
                          <div className="mt-1 text-sm font-bold text-white">
                            {verdict.exposure.balanceChanges.length}
                          </div>
                          <div className="text-[10px] text-slate-400">
                            {verdict.exposure.totalUsdOut > 0
                              ? `-$${verdict.exposure.totalUsdOut.toLocaleString()}`
                              : '$0.00 OUT'}
                          </div>
                        </div>
                        <div
                          className={cn(
                            'rounded-lg border p-2.5',
                            verdict.exposure.authorityMutations.length > 0
                              ? 'border-red-500/40 bg-red-500/[0.08]'
                              : 'border-[#1E2635] bg-[#06070A]'
                          )}
                        >
                          <div className="text-[10px] text-slate-500">{t('권한 변경', 'Auth Mutations')}</div>
                          <div
                            className={cn(
                              'mt-1 text-sm font-bold',
                              verdict.exposure.authorityMutations.length > 0 ? 'text-red-300' : 'text-emerald-300'
                            )}
                          >
                            {verdict.exposure.authorityMutations.length}
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {verdict.exposure.authorityMutations[0]?.authorityType ?? t('변경 없음', 'None')}
                          </div>
                        </div>
                        <div
                          className={cn(
                            'rounded-lg border p-2.5',
                            verdict.exposure.approvalExposures.length > 0
                              ? 'border-amber-500/40 bg-amber-500/[0.08]'
                              : 'border-[#1E2635] bg-[#06070A]'
                          )}
                        >
                          <div className="text-[10px] text-slate-500">{t('위임 노출', 'Approvals')}</div>
                          <div
                            className={cn(
                              'mt-1 text-sm font-bold',
                              verdict.exposure.approvalExposures.length > 0 ? 'text-amber-300' : 'text-emerald-300'
                            )}
                          >
                            {verdict.exposure.approvalExposures.length}
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {verdict.exposure.approvalExposures[0]?.unlimited
                              ? 'UNLIMITED'
                              : verdict.exposure.approvalExposures.length > 0
                                ? t('위임 활성', 'Delegated')
                                : t('노출 없음', 'None')}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {verdict.clearSign && (
                    <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-4 space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 text-xs font-bold text-white">
                          <Eye className="h-3.5 w-3.5 text-emerald-400" />
                          <span>{t('결정론 Clear-Sign 명세 (Verifiable WYSIWYS)', 'Clear-Sign Manifest (Verifiable WYSIWYS)')}</span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              navigator.clipboard?.writeText(verdict.clearSign!.manifestHash);
                              toast.success(t('WYSIWYS Manifest SHA-256 복사됨', 'Copied WYSIWYS Manifest SHA-256'));
                            }}
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono-tight text-[10px] text-cyan-200 hover:bg-cyan-500/20"
                          >
                            <Fingerprint className="h-2.5 w-2.5" />
                            {verdict.clearSign.manifestHash.slice(0, 10)}…
                          </button>
                          <button
                            type="button"
                            onClick={() => setClearSignExpanded((v) => !v)}
                            className="rounded border border-[#334155] bg-[#141923] px-2 py-0.5 font-mono-tight text-[10px] font-semibold text-slate-200 hover:text-white"
                          >
                            {clearSignExpanded ? t('요약 (Condensed)', 'Condensed') : t('상세 (Expanded)', 'Expanded')}
                          </button>
                        </div>
                      </div>
                      <div className="space-y-1.5">
                        {(clearSignExpanded
                          ? [...verdict.clearSign.condensed, ...verdict.clearSign.expanded.slice(0, 5)]
                          : verdict.clearSign.condensed
                        ).map((field, idx) => (
                          <div
                            key={`cs-${idx}`}
                            className="flex items-center justify-between gap-2 rounded-lg border border-[#1A202C] bg-[#06070A] px-2.5 py-1.5 text-[11px]"
                          >
                            <span className="shrink-0 text-slate-400">{field.label}</span>
                            <span
                              className={cn(
                                'truncate font-mono-tight font-semibold',
                                field.severity === 'CRITICAL'
                                  ? 'text-red-300'
                                  : field.severity === 'WARN'
                                    ? 'text-amber-300'
                                    : 'text-slate-200'
                              )}
                              title={field.fallbackText}
                            >
                              {field.value ?? field.fallbackText}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {/* 2. Connected Wallet Scan Summary Box (Revoke.cash-inspired Exposure Header) */}
              {walletScanSummary && (
                <div className="rounded-[6px] border border-cyan-500/25 bg-[#0D1017] p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-semibold text-cyan-300">
                          {t('연결된 지갑 실시간 스캔 결과 (비수탁 · 읽기 전용)', 'Connected Wallet Live Posture Scan')}
                        </span>
                        {riskyHeldMintsCount > 0 && (
                          <span className="rounded-full border border-red-500/35 bg-red-500/12 px-2 py-0.5 font-mono-tight text-[10px] font-bold text-red-300">
                            {t(`위험 노출 민트 ${riskyHeldMintsCount}건`, `${riskyHeldMintsCount} Risky Mints`)}
                          </span>
                        )}
                      </div>
                      <div className="mt-1 font-mono-tight text-sm text-white break-all">
                        {walletScanSummary.walletAddress}
                      </div>
                    </div>
                    {walletSession && (
                      <button
                        type="button"
                        disabled={walletScanning}
                        onClick={() => void runWalletScan(walletSession)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#2D3748] bg-[#141923] px-3 py-1.5 text-xs text-slate-200 transition hover:border-white/25 hover:text-white"
                      >
                        <RefreshCw className={cn('h-3.5 w-3.5', walletScanning && 'animate-spin')} />
                        {t('다시 스캔', 'Re-Scan')}
                      </button>
                    )}
                  </div>
                  <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                    <div className="rounded-lg border border-[#1E2635] bg-[#06070A] p-3">
                      <div className="text-[11px] text-slate-500">{t('SOL 잔액', 'SOL Balance')}</div>
                      <div className="mt-1 font-mono-tight text-base font-bold text-white">
                        {walletScanSummary.solBalance} SOL
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#1E2635] bg-[#06070A] p-3">
                      <div className="text-[11px] text-slate-500">{t('지갑 소유권', 'Wallet Owner')}</div>
                      <div
                        className={cn(
                          'mt-1 text-sm font-bold',
                          walletScanSummary.ownerReassigned ? 'text-red-400' : 'text-emerald-400'
                        )}
                      >
                        {walletScanSummary.ownerReassigned
                          ? t('탈취됨 (Assign)', 'Hijacked')
                          : t('정상 (본인 소유)', 'SystemProgram')}
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#1E2635] bg-[#06070A] p-3">
                      <div className="text-[11px] text-slate-500">{t('보유 Token-2022', 'Held Token-2022')}</div>
                      <div className="mt-1 font-mono-tight text-base font-bold text-white">
                        {walletScanSummary.scannedToken2022Mints.length}
                        {riskyHeldMintsCount > 0 && (
                          <span className="ml-1.5 text-xs font-semibold text-amber-300">
                            ({riskyHeldMintsCount} {t('주의', 'risk')})
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="rounded-lg border border-[#1E2635] bg-[#06070A] p-3">
                      <div className="text-[11px] text-slate-500">{t('최근 거래 수', 'Recent TXs')}</div>
                      <div className="mt-1 font-mono-tight text-base font-bold text-white">
                        {walletScanSummary.recentSignatureCount}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* 2B. Full SPL / Token-2022 Delegate Inventory & One-Click Non-Custodial Revoke */}
              {walletScanSummary && (
                <WalletRevokePanel
                  scan={walletScanSummary}
                  lang={lang}
                  onRevoked={() => {
                    if (walletSession) {
                      void runWalletScan(walletSession);
                    }
                  }}
                />
              )}

              {/* 3. Blowfish 2-Column Comparison: Displayed vs Actual Execution */}
              <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Layers className="h-4 w-4 text-slate-400" />
                    <h3 className="text-sm font-bold text-white">
                      {t('화면에 보인 내용 vs 실제 실행될 내용', 'Displayed Intent vs Actual On-Chain Execution')}
                    </h3>
                  </div>
                  {verdict.intentDiff.mismatchDetected && (
                    <span className="rounded-full border border-red-500/35 bg-red-500/12 px-2.5 py-0.5 text-[11px] font-bold text-red-300">
                      {t('화면 표시와 실제 실행 불일치', 'INTENT MISMATCH DETECTED')}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  {/* Left: Displayed */}
                  <div className="rounded-[6px] border border-[#232B3A] bg-[#06070A] p-4">
                    <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      <Eye className="h-3.5 w-3.5 text-slate-500" />
                      {t('화면에 보인 내용 (지갑 · 스캐너 표시)', 'WHAT THE UI DISPLAYED')}
                    </div>
                    <div className="mt-2.5 text-sm font-medium leading-relaxed text-slate-200">
                      {localizeDisplayedIntent(verdict.intentDiff.displayedUiIntent, lang)}
                    </div>
                    {verdict.findings.some((f) => f.zeroDeltaMasking) && (
                      <div className="mt-2.5 inline-flex items-center gap-1.5 rounded-md border border-[#232B3A] bg-[#141923] px-2.5 py-1 text-[11px] text-slate-300">
                        {t('표시되는 자산 변화: $0 (겉보기 정상)', 'Displayed balance delta: $0 (looks harmless)')}
                      </div>
                    )}
                  </div>

                  {/* Right: Actual Execution */}
                  <div
                    className={cn(
                      'rounded-[6px] border p-4',
                      verdict.verdict === 'REJECT'
                        ? 'border-red-500/35 bg-red-500/[0.06]'
                        : verdict.verdict === 'HOLD'
                          ? 'border-amber-500/30 bg-amber-500/[0.06]'
                          : 'border-emerald-500/30 bg-emerald-500/[0.06]'
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                        <Zap
                          className={cn(
                            'h-3.5 w-3.5',
                            verdict.verdict === 'REJECT'
                              ? 'text-red-400'
                              : verdict.verdict === 'HOLD'
                                ? 'text-amber-400'
                                : 'text-emerald-400'
                          )}
                        />
                        {t('실제 실행될 내용 (온체인 바이트 해독)', 'ACTUAL ON-CHAIN EXECUTION')}
                      </span>
                    </div>
                    <div className="mt-2.5 text-sm font-semibold leading-relaxed text-white">
                      {sanitizeHumanText(verdict.intentDiff.actualExecutedSummary)}
                    </div>
                    {verdict.authorityChanges.length > 0 && (
                      <div className="mt-2.5 space-y-1.5">
                        {verdict.authorityChanges.slice(0, 3).map((ac, idx) => (
                          <div
                            key={idx}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2635] bg-[#06070A]/90 px-2.5 py-1.5 font-mono-tight text-[11px]"
                          >
                            <span className="text-red-300 font-semibold">{ac.authorityType}</span>
                            <span className="text-slate-300">→ {truncateMiddle(ac.newAuthority, 8, 6)}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* 4. Busan STO O/X Listing Checklist */}
              {verdict.stoIssuanceChecklist && (
                <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="text-xs font-semibold text-amber-300">
                        {t('Token-2022 권한·확장 1페이지 상장 체크리스트', 'Token-2022 Permission & Extension 1-Page Checklist')}
                      </div>
                      <div className="mt-0.5 text-xs text-slate-400">
                        {t(
                          'PermanentDelegate · 업그레이드형 TransferHook · 발행사 키 일치 사전 심사 (퍼블릭 솔라나는 법정 등록 원장이 아님)',
                          'Pre-listing check for PermanentDelegate, upgradeable TransferHook & issuer key match (non-statutory audit reference)'
                        )}
                      </div>
                    </div>
                    <span
                      className={cn(
                        'rounded-lg border px-3 py-1.5 font-mono-tight text-xs font-bold',
                        verdict.stoIssuanceChecklist.decision === 'DO_NOT_LIST'
                          ? 'border-red-500/40 bg-red-500/15 text-red-300'
                          : verdict.stoIssuanceChecklist.decision === 'HOLD'
                            ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                            : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      )}
                    >
                      {verdict.stoIssuanceChecklist.decision === 'DO_NOT_LIST'
                        ? t('상장 불가 (DO NOT LIST)', 'DO NOT LIST')
                        : verdict.stoIssuanceChecklist.decision === 'HOLD'
                          ? t('규제 공시 확인 · 보류', 'HOLD FOR COMPLIANCE')
                          : t('상장 승인 가능 (LIST)', 'LIST APPROVED')}
                    </span>
                  </div>

                  <div className="divide-y divide-white/[0.06] rounded-[6px] border border-[#1E2635] bg-[#06070A]">
                    {verdict.stoIssuanceChecklist.rows.map((row) => (
                      <div key={row.key} className="flex items-start justify-between gap-4 px-4 py-3 text-xs">
                        <div className="flex items-start gap-2.5 min-w-0">
                          {row.status === 'FAIL' ? (
                            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                          ) : row.status === 'WARN' ? (
                            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                          ) : (
                            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                          )}
                          <div className="min-w-0">
                            <div className="font-semibold text-white">
                              {t(row.labelKo, row.labelEn)}{' '}
                              <span className="ml-1 font-mono-tight text-[11px] font-normal text-slate-400">
                                ({row.value})
                              </span>
                            </div>
                            <div className="mt-0.5 text-slate-400 leading-relaxed">
                              {t(row.noteKo, row.noteEn)}
                            </div>
                          </div>
                        </div>
                        <span
                          className={cn(
                            'shrink-0 rounded-md px-2 py-0.5 font-mono-tight text-[10px] font-bold',
                            row.status === 'FAIL'
                              ? 'bg-red-500/15 text-red-300'
                              : row.status === 'WARN'
                                ? 'bg-amber-500/15 text-amber-300'
                                : 'bg-emerald-500/15 text-emerald-300'
                          )}
                        >
                          {row.status}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* 5. RugCheck-Style 1-Line Expandable Findings Accordion (ZERO raw rule codes!) */}
              <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-bold text-white">
                      {t(
                        `탐지된 위험 항목 (${verdict.findings.length}건)`,
                        `Detected Security Risks (${verdict.findings.length})`
                      )}
                    </h3>
                  </div>
                  {verdict.findings.length > 1 && (
                    <button
                      type="button"
                      onClick={() => {
                        const allOpen = verdict.findings.every((f) => expandedFindingIds[f.id]);
                        if (allOpen) {
                          setExpandedFindingIds({});
                        } else {
                          const next: Record<string, boolean> = {};
                          verdict.findings.forEach((f) => {
                            next[f.id] = true;
                          });
                          setExpandedFindingIds(next);
                        }
                      }}
                      className="text-xs font-medium text-slate-400 transition hover:text-white"
                    >
                      {verdict.findings.every((f) => expandedFindingIds[f.id])
                        ? t('모두 접기', 'Collapse all')
                        : t('모두 펼치기', 'Expand all')}
                    </button>
                  )}
                </div>

                {verdict.findings.length === 0 ? (
                  <div className="flex items-center gap-3 rounded-[6px] border border-emerald-500/25 bg-emerald-500/[0.06] p-4 text-sm text-emerald-200">
                    <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
                    <span>
                      {t(
                        '숨겨진 권한 탈취, 위장 포기 확장, 미고정 외부 호출 등 위험 항목이 0건입니다.',
                        'Zero hidden authority takeovers, Renouncement Theatre traps, or unpinned CPI risks found.'
                      )}
                    </span>
                  </div>
                ) : (
                  <div className="space-y-2">
                    {sortFindingsByImpact(verdict.findings).map((f, idx) => {
                      const human = translateFinding(f, lang);
                      const isOpen = expandedFindingIds[f.id] ?? idx === 0;
                      const sevLabel =
                        f.severity === 'CRITICAL'
                          ? t('차단', 'CRITICAL')
                          : f.severity === 'HIGH'
                            ? t('주의', 'HIGH')
                            : f.severity === 'MEDIUM'
                              ? t('확인', 'MEDIUM')
                              : t('참고', 'INFO');

                      return (
                        <div
                          key={f.id}
                          className={cn(
                            'rounded-[6px] border transition',
                            f.severity === 'CRITICAL'
                              ? 'border-red-500/25 bg-[#06070A]'
                              : f.severity === 'HIGH'
                                ? 'border-amber-500/25 bg-[#06070A]'
                                : 'border-[#232B3A] bg-[#06070A]'
                          )}
                        >
                          <button
                            type="button"
                            onClick={() => toggleFinding(f.id)}
                            className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-white/[0.02]"
                          >
                            <div className="flex min-w-0 items-center gap-2.5">
                              <span
                                className={cn(
                                  'shrink-0 rounded-md px-2 py-0.5 text-[10px] font-bold',
                                  f.severity === 'CRITICAL'
                                    ? 'bg-[#F05252] text-white'
                                    : f.severity === 'HIGH'
                                      ? 'bg-[#F5A623] text-slate-950'
                                      : 'bg-[#141923] text-slate-300'
                                )}
                              >
                                {sevLabel}
                              </span>
                              <span className="truncate text-[13px] font-semibold text-white">
                                {human.title}
                              </span>
                            </div>
                            <div className="flex shrink-0 items-center gap-2.5 text-slate-400">
                              {human.impactTag && (
                                <span className="hidden md:inline rounded-md border border-[#232B3A] bg-[#141923] px-2 py-0.5 text-[10px] font-medium text-slate-300">
                                  {human.impactTag}
                                </span>
                              )}
                              {f.affectedAddress && (
                                <span className="hidden sm:inline font-mono-tight text-[11px] text-slate-500">
                                  {truncateMiddle(f.affectedAddress, 5, 4)}
                                </span>
                              )}
                              {isOpen ? (
                                <ChevronUp className="h-4 w-4 text-slate-400" />
                              ) : (
                                <ChevronDown className="h-4 w-4 text-slate-500" />
                              )}
                            </div>
                          </button>

                          {isOpen && (
                            <div className="border-t border-[#1A202C] bg-[#0D1017]/50 px-4 py-3 space-y-2">
                              <p className="text-xs leading-relaxed text-slate-300">
                                {human.summary}
                              </p>
                              {(f.affectedAddress || f.zeroDeltaMasking) && (
                                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                                  {f.affectedAddress && (
                                    <span className="inline-flex items-center gap-1 rounded-md border border-[#1E2635] bg-[#06070A] px-2 py-0.5 font-mono-tight text-[10px] text-slate-300">
                                      {t('영향 주소:', 'Target:')}{' '}
                                      {truncateMiddle(f.affectedAddress, 8, 6)}
                                    </span>
                                  )}
                                  {f.zeroDeltaMasking && (
                                    <span className="inline-flex items-center gap-1 rounded-md border border-red-500/25 bg-red-500/10 px-2 py-0.5 text-[10px] font-semibold text-red-300">
                                      {t('$0 변화 위장 수법', '$0 Balance Delta Masking')}
                                    </span>
                                  )}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </Tabs.Content>

            {/* ------------------------------------------------------------- */}
            {/* TAB 2: AUTHORITY FLOW GRAPH + EXECUTION TRACE + ANCHOR IDL CI */}
            {/* ------------------------------------------------------------- */}
            <Tabs.Content value="graph" className="space-y-4">
              {/* Full-Width Spacious Authority Flow Graph */}
              <div className="h-[460px] rounded-[6px] border border-[#232B3A] bg-[#0D1017] overflow-hidden">
                <AuthorityFlowGraph
                  verdict={verdict}
                  activeNodeFilter={activeNodeFilter}
                  onSelectNodeFilter={setActiveNodeFilter}
                />
              </div>

              {/* Execution Trace (Interactive Filter Linked to Graph) */}
              <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-white">
                    {t(
                      `명령 실행 추적 (${filteredTrace.length}/${verdict.trace.length}단계)`,
                      `Instruction Execution Trace (${filteredTrace.length}/${verdict.trace.length} steps)`
                    )}
                  </h3>
                  {activeNodeFilter && (
                    <button
                      type="button"
                      onClick={() => setActiveNodeFilter(null)}
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-1 font-mono-tight text-[11px] text-cyan-300 hover:bg-cyan-500/20"
                    >
                      {t(`필터 해제: ${activeNodeFilter} ×`, `Clear filter: ${activeNodeFilter} ×`)}
                    </button>
                  )}
                </div>

                <div className="divide-y divide-white/[0.06] rounded-[6px] border border-[#1E2635] bg-[#06070A]">
                  {filteredTrace.map((step, i) => (
                    <div
                      key={i}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={cn(
                            'rounded px-1.5 py-0.5 font-mono-tight text-[10px] font-semibold',
                            step.risk === 'CRITICAL'
                              ? 'bg-red-500/15 text-red-300'
                              : step.risk === 'WARN'
                                ? 'bg-amber-500/15 text-amber-300'
                                : 'bg-[#141923] text-slate-300'
                          )}
                        >
                          d{step.depth}
                        </span>
                        <span className="font-semibold text-white">{step.program}</span>
                        <span className="font-mono-tight text-cyan-300">{step.action}</span>
                      </div>
                      <span className="text-slate-400">{step.detail}</span>
                    </div>
                  ))}
                  {filteredTrace.length === 0 && (
                    <div className="px-4 py-4 text-center text-xs text-slate-500">
                      {t('선택한 노드와 일치하는 실행 단계가 없습니다.', 'No trace steps match the selected node.')}
                    </div>
                  )}
                </div>
              </div>

              {/* Anchor IDL 9-Rule Audit & Live BPF Watchdog */}
              <div className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5 space-y-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="flex items-center gap-2 text-sm font-bold text-white">
                      <FileCode2 className="h-4 w-4 text-cyan-400" />
                      {t(
                        '스마트컨트랙트(Anchor IDL) 9규칙 감사 & BPF 업그레이드 감시',
                        'Anchor IDL 9-Rule Audit & Live BPF Upgrade Watchdog'
                      )}
                    </h3>
                    <p className="mt-1 text-xs text-slate-400">
                      {t(
                        '배포 전 GitHub Actions CI에서 취약 IDL을 자동 차단하고, 배포 후 메인넷 BPF 업그레이드 권한을 실시간 확인합니다.',
                        'Blocks vulnerable Anchor IDLs in CI pre-deploy and watches live Mainnet BPF upgrade authorities post-deploy.'
                      )}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowCiYaml((p) => !p)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#2D3748] bg-[#141923] px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-white/25 hover:text-white"
                    >
                      <GitBranch className="h-3.5 w-3.5 text-cyan-400" />
                      {showCiYaml ? t('CI YAML 숨기기', 'Hide CI YAML') : t('GitHub Actions CI 보기', 'View CI YAML')}
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      void runIdlAudit(
                        VULNERABLE_ANCHOR_IDL,
                        t('취약 Anchor IDL 감사 (Loopscale형)', 'Vulnerable Anchor IDL Audit')
                      )
                    }
                    className="rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-1.5 text-xs font-semibold text-red-200 transition hover:bg-red-500/20"
                  >
                    {t('취약 IDL 테스트 (차단)', 'Test Vulnerable IDL (REJECT)')}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void runIdlAudit(
                        SAFE_ANCHOR_IDL,
                        t('안전한 부산 STO 에스크로 IDL 감사', 'Hardened STO Escrow IDL Audit')
                      )
                    }
                    className="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/20"
                  >
                    {t('안전 IDL 테스트 (통과 · 오탐 0)', 'Test Safe IDL (ALLOW)')}
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void runOmni(LIVE_ADDRESSES.DRIFT_PROGRAM_ID, {
                        clusterOverride: 'mainnet-beta',
                        profileOverride: 'busan-sto-custody',
                        openTab: 'graph',
                      })
                    }
                    className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20"
                  >
                    {t('메인넷 Drift BPF 업그레이드 권한 실시간 조회', 'Watch Live Mainnet Drift BPF')}
                  </button>
                </div>

                {showCiYaml && (
                  <div className="relative">
                    <button
                      type="button"
                      onClick={() => {
                        void navigator.clipboard.writeText(GITHUB_ACTIONS_CI_YAML);
                        toast.success(t('CI YAML 복사 완료', 'Copied GitHub Actions CI YAML'));
                      }}
                      className="absolute right-2.5 top-2.5 inline-flex items-center gap-1 rounded-md border border-[#2D3748] bg-[#141923] px-2 py-1 text-[10px] font-medium text-slate-200 hover:border-white/25"
                    >
                      <Copy className="h-3 w-3" /> {t('복사', 'Copy')}
                    </button>
                    <pre className="overflow-x-auto rounded-[6px] border border-[#232B3A] bg-[#06070A] p-4 font-mono-tight text-[11px] leading-relaxed text-slate-300">
                      {GITHUB_ACTIONS_CI_YAML}
                    </pre>
                  </div>
                )}
              </div>
            </Tabs.Content>

            {/* ------------------------------------------------------------- */}
            {/* TAB 3: TAMPER-EVIDENT ZERO-TRUST PROOF (RFC 6962 + DEVNET)    */}
            {/* ------------------------------------------------------------- */}
            <Tabs.Content value="proof" className="space-y-4">
              <div className="rounded-[6px] border border-cyan-500/25 bg-[#0D1017] p-4 text-xs leading-relaxed">
                <div className="flex items-center gap-2 font-bold text-cyan-300">
                  <Fingerprint className="h-4 w-4" />
                  {t(
                    '운영자 DB를 믿지 않아도 검증되는 영수증 (RFC 6962 Zero-Trust)',
                    'Zero-Trust Audit Trail (Verify Without Trusting the Operator)'
                  )}
                </div>
                <p className="mt-1.5 text-slate-300">
                  {t(
                    '차단된 거래는 블록체인에 기록되지 않습니다. 아래 8종 DB 변조 · Split-View 시뮬레이션 버튼을 직접 눌러보세요 — 운영자가 기록을 삭제·수정하거나 진짜 키로 이중 장부를 만들어도, 브라우저가 빌드 고정 공개키 핀 · C2SP 서명 노트 · RFC 9162 일관성 증명 · Solana Devnet Slot 530,472,976 앵커로 즉시 적발합니다.',
                    'Rejected transactions never land on-chain. Trigger any of the 7 DB tamper simulations below — even if the operator alters or re-signs the log, your browser catches it offline via compile-time pinned keys, RFC 6962 Merkle proofs, and the Solana Devnet Slot 530,472,976 Memo anchor.'
                  )}
                </p>
              </div>

              <div className="overflow-hidden rounded-[6px] border border-[#232B3A] bg-[#0D1017]">
                <CryptographicRail
                  verdict={verdict}
                  evidencePack={evidencePack}
                  serverPubKeys={serverPubKeys}
                  policyProfileId={policyProfileId}
                  onEvidencePackUpdated={(pack) => setEvidencePack(pack)}
                />
              </div>
            </Tabs.Content>
          </Tabs.Root>
        </main>
      )}

      {/* ===================================================================== */}
      {/* STEP 2B: WALLET SCAN & LITESVM RPC FIREWALL VIEW                      */}
      {/* ===================================================================== */}
      {view === 'firewall' && (
        <main className="mx-auto w-full max-w-5xl flex-1 space-y-5 px-4 py-6 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => navigateTo('home')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#0D1017] px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-white/[0.18] hover:bg-[#141923] hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t('스캐너로 돌아가기', 'Back to Scanner')}
            </button>
            <span className="text-xs text-slate-400">
              {t(
                '비수탁 내 지갑 스캔 + LiteSVM v1.6.3 로컬 JSON-RPC 방화벽 (-32002)',
                'Non-Custodial Wallet Scan + LiteSVM v1.6.3 Local JSON-RPC Firewall (-32002)'
              )}
            </span>
          </div>

          {/* 1. Non-Custodial Wallet Scan Card */}
          <section className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="max-w-xl">
                <div className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                  <Lock className="h-3 w-3" />
                  {t('100% 비수탁 · 서명 요청 없음', '100% Non-Custodial · Zero Signing')}
                </div>
                <h2 className="mt-2.5 text-lg font-bold tracking-tight text-white">
                  {t('내 솔라나 지갑 안전 상태 즉시 스캔', 'Scan Your Solana Wallet Posture')}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  {t(
                    'Phantom/Solflare 지갑을 연결하거나 데모 지갑을 눌러 지갑 소유권(Assign 잠금)과 보유 Token-2022 영구 압류 권한을 실시간 검사합니다.',
                    'Connect Phantom/Solflare or run the Demo Wallet to check SystemProgram owner lockouts and held Token-2022 traps.'
                  )}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => setWalletModalOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-xs font-bold text-[#07090E] transition hover:bg-slate-200"
                >
                  <Wallet className="h-3.5 w-3.5" />
                  {t('지갑 연결 · 주소 입력', 'Connect Wallet')}
                </button>
                <button
                  type="button"
                  disabled={walletScanning}
                  onClick={() => {
                    const demo = DEMO_WALLET_SESSIONS[0];
                    setWalletSession(demo);
                    void runWalletScan(demo);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {t('데모 지갑 즉시 스캔', 'Scan Demo Wallet')}
                </button>
                <button
                  type="button"
                  disabled={walletScanning}
                  onClick={() => {
                    const demo = DEMO_WALLET_SESSIONS[0];
                    setWalletSession(demo);
                    void runWalletScan(demo, { demoWithDelegates: true });
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/35 bg-amber-500/10 px-4 py-2 text-xs font-semibold text-amber-200 transition hover:bg-amber-500/20"
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {t('위임 권한 원클릭 Revoke 체험', 'Try One-Click Delegate Revoke')}
                </button>
              </div>
            </div>
          </section>

          {/* 2. Live Interactive AI Agent & LiteSVM RPC Firewall */}
          <section className="rounded-[6px] border border-[#232B3A] bg-[#0D1017] p-5">
            <RpcFirewallPane
              onFirewallResult={(res) => {
                setVerdict(res.verdict);
                setEvidencePack(res.evidencePack);
                setServerPubKeys(res.serverPubKeys);
              }}
            />
          </section>

          {/* 3. Direct Jump to RFC 6962 Proof if a Firewall TX ran */}
          {verdict && evidencePack && (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => {
                  setView('result');
                  setResultTab('proof');
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/20"
              >
                <Fingerprint className="h-4 w-4" />
                {t(
                  '방금 차단된 기록의 위변조 불가 증명(RFC 6962) 보기 →',
                  'Inspect RFC 6962 Tamper Proof for This Block →'
                )}
              </button>
            </div>
          )}
        </main>
      )}

      {/* ===================================================================== */}
      {/* STEP 2C: SQUADS v4 MULTISIG WATCHDOG & ALERT VIEW                     */}
      {/* ===================================================================== */}
      {view === 'watchdog' && (
        <main className="mx-auto w-full max-w-5xl flex-1 space-y-5 px-4 py-6 sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => navigateTo('home')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/[0.09] bg-[#0D1017] px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-white/[0.18] hover:bg-[#141923] hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              {t('스캐너로 돌아가기', 'Back to Scanner')}
            </button>
            <span className="text-xs text-slate-400">
              {t(
                'Squads v4 멀티시그 거버넌스 워치독 · 웹훅 테스트 & 일일 스냅샷 (1초 실시간 감시는 CLI 데몬)',
                'Squads v4 Multisig Governance Watchdog · Webhook Test & Daily Snapshot (~1s live via CLI daemon)'
              )}
            </span>
          </div>
          <WatchdogPanel lang={lang} />
        </main>
      )}
    </div>
  );
}

# ProofGate (`pgate-solana`) — Master Design System (`DESIGN.md`)

> **Visual Benchmark:** Inspired by **Arkham Intelligence (`arkm.com` / `intel.arkm.com`)** — a dark-mode-first, Bloomberg-terminal-meets-Web3 institutional blockchain intelligence interface engineered for high-density forensic scannability, zero decorative fluff, and immediate threat recognition.
>
> **Single Source of Truth:** CSS custom properties live in [design-tokens.css](packages/web/src/styles/design-tokens.css) and are loaded via [globals.css](packages/web/src/app/globals.css) and [layout.tsx](packages/web/src/app/layout.tsx).

---

## 1. Core Design Philosophy (Arkham Intelligence Principles)

1. **Dark Operational Environment, Not Inverted Light Mode**
   - Avoid pure `#000000` glare and washed-out navy SaaS cards. Use calibrated carbon-obsidian elevation (`#06070A` → `#0D1017` → `#141923` → `#1C2331`) separated by crisp `1px` hairlines (`#1E2430`).
2. **Elevation Through Surface Lightness & Hairlines (Not Heavy Shadows)**
   - Institutional data terminals separate modules using stepped luminance and sharp `1px` borders, never blurry floating drop-shadows or glossy gradients.
3. **Angular Terminal Geometry (Zero Bubbly SaaS Pills)**
   - Panels use `6px` (`--ark-radius-md`), controls/inputs use `4px` (`--ark-radius-sm`), and telemetry badges/tags use `2px` (`--ark-radius-xs`) — sharp, engineered, verifiable.
4. **Monospace Telemetry & Tabular Alignment Everywhere**
   - Every Solana address, TX hash, Merkle root, USD delta, latency measurement, slot number, and uppercase section header uses **`IBM Plex Mono`** with `font-variant-numeric: tabular-nums lining-nums` so columns never jitter.
5. **Restrained Monochrome Base + Surgical Semantic Accents**
   - 90% of the screen stays cool carbon & slate (`#E8EDF2`, `#8FA0AF`, `#5C6C7D`) so semantic signals (`#FF3B4E` REJECT, `#F5A623` HOLD, `#00C896` ALLOW, `#00D1FF` VERIFIED TELEMETRY, `#2563EB` INTEL BLUE) strike the eye in under 300ms.

---

## 2. Color Token Master Table

| Token | Hex / Value | Role |
|---|---|---|
| `--ark-bg-0` | `#06070A` | Primary terminal canvas & deep inset wells |
| `--ark-bg-1` | `#0D1017` | Primary modular card / panel surface |
| `--ark-bg-2` | `#141923` | Elevated header, active tab, table hover row |
| `--ark-bg-3` | `#1C2331` | Interactive active press / selected button |
| `--ark-border-subtle` | `#1A202C` | Inner dividers, table row hairlines |
| `--ark-border` | `#232B3A` | Default panel & input border |
| `--ark-border-strong` | `#334155` | Hover / focus structural border |
| `--ark-text-primary` | `#EDF2F7` | Headlines, primary metrics, high-emphasis copy |
| `--ark-text-secondary` | `#94A3B8` | Supporting labels, descriptions |
| `--ark-text-muted` | `#64748B` | Captions, table headers, inactive metadata |
| `--ark-blue` | `#2563EB` | Primary Arkham interactive action / active query |
| `--ark-blue-bright` | `#3B82F6` | Link & focus ring accent |
| `--ark-cyan` | `#00D1FF` | Live cryptographic telemetry, pinned key, graph edge |
| `--ark-emerald` | `#00C896` | `ALLOW`, verified inclusion/consistency, safe inflow |
| `--ark-amber` | `#F5A623` | `HOLD`, regulatory disclosure, warning posture |
| `--ark-crimson` | `#FF3B4E` | `REJECT`, authority hijack, `-32002/-32003`, tamper caught |

---

## 3. Typography Master System

Loaded via `next/font/google` in [layout.tsx](packages/web/src/app/layout.tsx):

| Role | CSS Variable | Font Stack | Weight / Tracking | Usage |
|---|---|---|---|---|
| **Display / Hero** | `--font-display` | `Space Grotesk`, `Noto Sans KR`, sans-serif | `700` / `-0.03em` | Page hero title, verdict headline, big KPI numerals |
| **UI Sans / Body** | `--font-sans` | `Inter`, `Noto Sans KR`, system-ui, sans-serif | `400–600` / `-0.01em` | Interface chrome, Korean explanations, buttons |
| **Data / Telemetry** | `--font-mono` | `IBM Plex Mono`, `JetBrains Mono`, ui-monospace | `400–600` / `tabular-nums` | Addresses, hashes, JSON-RPC logs, uppercase `10–11px` kickers (`0.08em–0.12em` tracking) |

### Type Scale Rules
- **Hero H1:** `clamp(2rem, 4.2vw, 3.35rem)`, line-height `1.12`, tight `-0.03em`
- **Panel Title:** `14px–16px`, weight `600`, `--ark-text-primary`
- **Section Kicker:** `10px–11px`, `IBM Plex Mono`, uppercase, tracking `0.1em`, `--ark-text-muted`
- **Table Header:** `10px–11px`, `IBM Plex Mono`, uppercase, tracking `0.08em`, `--ark-bg-2` background
- **Numeric KPI:** `font-variant-numeric: tabular-nums lining-nums` mandatory

---

## 4. Geometry, Spacing & Motion

| Token | Value | Usage |
|---|---|---|
| `--ark-radius-xs` | `2px` | Inline status tags, kbd hints, rule code chips |
| `--ark-radius-sm` | `4px` | Buttons, segmented switches, input boxes, badges |
| `--ark-radius-md` | `6px` | Modular cards, verdict panels, modals, inspector frames |
| `--ark-header-h` | `52px` | Sticky top Arkham command bar |
| `--ark-ticker-h` | `28px` | Top live intelligence telemetry ribbon |
| **Grid Texture** | `24px × 24px` subtle `#1E2430` radial dot matrix | Hero background depth without noisy gradients |
| **Transitions** | `120ms cubic-bezier(0.2, 0, 0.38, 0.9)` | Instant, crisp, non-bouncy terminal responsiveness |

---

## 5. Component Anatomy Rules

- **Top Telemetry Strip + Sticky Command Bar:** Compact `28px` monospace status ticker (Network, Pinned Signer Key, Devnet Anchor Slot, 0 LLM status) above a `52px` sharp dark header with segmented module tabs.
- **Arkham Intelligence Search Bar:** Full-width single-row query bar (`#0D1017` fill, `1px solid #232B3A`, `#00D1FF` / `#3B82F6` focus border, sharp `4px` radius, uppercase `[⌘K]` keycap, crisp white/blue submit button).
- **Verdict Hero Banner:** Solid `#0D1017` card with a **2px top semantic edge bar** (`#FF3B4E` / `#F5A623` / `#00C896`), sharp `6px` corners, high-contrast tabular risk ring, and 2-column "Loss vs Gain" forensic breakdown.
- **Modular Intelligence Cards:** `1px solid #232B3A`, `#0D1017` background, `6px` radius, hover shifts to `#141923` with semantic accent border (`#FF3B4E/50`, `#F5A623/50`, `#00C896/50`), monospace category header (`MAINNET // SQUADS PDA`).
- **Data Tables & Receipts:** `1px solid #1A202C` horizontal hairlines, `#141923` sticky headers, `IBM Plex Mono` values, instant 1-click copy icons.

---

## 6. Do / Don't Enforcement

- **DO** keep dark surfaces crisp (`#06070A` / `#0D1017` / `#141923`) with sharp `4px–6px` corners and `1px` hairlines.
- **DO** render every address, slot, hash, latency, and USD delta in `IBM Plex Mono` with `tabular-nums`.
- **DON'T** use glossy glassmorphism, heavy colored drop shadows, neon rainbow gradients, or bubbly `rounded-2xl`/`rounded-full` card containers.
- **DON'T** sacrifice Korean readability (`word-break: keep-all`, crisp `Noto Sans KR` fallback paired with `Inter` & `Space Grotesk`).

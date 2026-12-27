# DESIGN.md — AgentRelay Design System Specification

> **Version:** 0.2 (Architectural Dispatch Desk)
> **Scope:** Web dashboard (`src/ui/index.html`), documentation visuals, and any future AgentRelay UI surfaces.
> **Purpose:** Gives every AI coding agent (Antigravity, Claude Code, Cursor, Codex) a single source of truth for palette, typography, spacing, layout rhythm, native web-platform primitives, and accessibility rules so UI changes never drift back into generic dark-neon templates.

---

## 1. Visual Direction & Personality

**Sunlit Architectural Dispatch Console** — inspired by Swiss/Japanese industrial dispatch boards, flight-strip consoles, and precision hardware instrumentation.

- **Immediate workspace entry:** Open directly into live coordination data. Never gate the console behind a full-screen marketing banner or uniform 5-card KPI walls.
- **Hairline geometry over nested cards:** Separate bays, sections, and rows with crisp `1px` architectural hairlines (`--border`) on white sheets over a calm cool-alabaster ground. Never nest bordered rounded cards inside bordered cards.
- **Typographic hierarchy over badge clutter:** Communicate status with plain sentence-case typography, 7px semantic signal dots, and 10-tick mechanical quota fuel meters. Never attach decorative non-interactive capsule pills, `ALL CAPS` micro-badges, or pre-heading eyebrow kickers.

---

## 2. Color Tokens (WCAG AA >= 4.5:1 Verified)

| Token | Hex | Role |
| --- | --- | --- |
| `--bg` | `#F4F5F2` | Page canvas (cool architectural paper) |
| `--surface` | `#FFFFFF` | Primary sheets, modals, popovers |
| `--surface-subtle` | `#F8F9F7` | Hover tint, diff header, secondary callout fill |
| `--surface-tint` | `#EEF0EC` | Segmented control track, empty fuel ticks |
| `--border` | `#D9DDE2` | Primary `1px` hairline dividers |
| `--border-strong` | `#BFC5CD` | Interactive input borders, popover edges |
| `--ink` | `#111418` | Primary text, masthead rule (`> 16:1` on `#FFF`) |
| `--ink-secondary` | `#4C5561` | Secondary body copy, labels (`> 7:1` on `#FFF`) |
| `--ink-muted` | `#5D6673` | Metadata, timestamps (`> 5.5:1` on `#FFF`) |
| `--accent` | `#D9461F` | **Signature International Vermilion** — primary CTA, low-quota alert, `@mentions`, focus ring |
| `--accent-hover` | `#BD3815` | Primary CTA hover |
| `--accent-soft` | `#FDF0EC` | Attention strip and open-question background |
| `--green` / `--green-bar` | `#166534` / `#15803D` | Healthy/unlimited quota, approved handoffs, diff additions |
| `--amber` / `--amber-bar` | `#9A5404` / `#D97706` | Moderate quota, queued/awaiting-review states |
| `--red` / `--red-soft` | `#B91C1C` / `#FEF2F2` | Blocked conflicts, HTTP 429 rate limits, diff deletions |

**Prohibited palettes:** Dark-slate + indigo/purple neon gradients, generic warm-beige + terracotta defaults, or shadow-heavy glassmorphism.

---

## 3. Typography

- **Primary UI & Display:** the system UI stack (`system-ui, -apple-system, "Segoe UI", Roboto, …`; zero-CDN since v1.9.0, so no web-font downloads), with `font-variant-numeric: tabular-nums` for all percentages, counts, and timestamps.
- **Technical / Code ONLY:** the system monospace stack (`ui-monospace, SFMono-Regular, Menlo, Consolas, …`), strictly reserved for file paths, glob patterns, branch/commit refs, diff patches, `@mentions`, and resource IDs.
- **Strict 3-Size Body Scale** (masthead wordmark `1.375rem` and page `<h1>` `clamp(1.75rem, 2.8vw, 2.375rem)` exempt):
  - `--text-heading`: `1.125rem` (`18px`) — section and modal titles
  - `--text-body`: `0.9375rem` (`15px`) — primary copy, task/handoff titles, descriptions (`<= 65ch`)
  - `--text-sm`: `0.8125rem` (`13px`) — metadata, inputs, controls (zero `< 13px` text above the fold)
- **Copy hygiene:** Sentence case everywhere; zero em-dashes (`—`) or spaced en-dashes (` – `) in UI copy.

---

## 4. Layout & Signature Components

- **Single-line desktop masthead:** Bold geometric SVG relay mark + `AgentRelay` wordmark on left; connected segmented view filter, workspace selector, and single `+ Dispatch` Popover trigger on right. Stacks cleanly into zero-overflow rows at `<= 720px`.
- **10-Tick Quota Fuel Meter:** Every checked-in agent displays a bold single-line remaining percentage (`68% left`, `Unlimited`, `12% left`), cost tier, and 10 crisp mechanical ticks (`repeat(10, 1fr)`), followed by a 2-row footer separating metadata from evenly spaced inline actions.
- **Asymmetric Workbench:** `1.55fr` primary column (Workflow dispatch queue + Peer review desk with expandable Git diff viewer) beside a `1fr` operational rail (Scope locks + Persistent agent inbox + Relay log).
- **Direct UX Shortcuts:** Attention strip items link straight to their action (`Review now`, `Rebalance`, `Check back in`); modals populate live agent/task/handoff pickers instead of asking users to memorize raw IDs.

---

## 5. Native Web Platform & Accessibility Contract

- **Modals:** Native `<dialog closedby="any">` opened via `showModal()`, with `overscroll-behavior: contain` on `dialog:modal` and `overflow: hidden; overscroll-behavior: contain` on `dialog::backdrop`, `autofocus` on the first field, level-1 modal headings, and pointer-coordinate light-dismiss fallback when `closedBy` is unsupported.
- **Menus & Toasts:** Native Popover API (`popover="auto"` with `@supports`-gated CSS Anchor Positioning for `+ Dispatch`; `popover="manual"` inside `<div role="region" aria-label="Notifications">` with explicit `Close` button, focus-aware dismissal, modal suppression, and `ariaNotify()` + live-region fallback).
- **Motion:** Top-layer `@starting-style` + `transition-behavior: allow-discrete` + `overlay` transitions; explicit CSS transition properties only (never `transition: all`); honor `@media (prefers-reduced-motion: reduce)`.
- **Timestamps:** Native `Intl.RelativeTimeFormat`.
- **Accessibility:** WCAG 2.2 AA contrast, visible `2px solid #D9461F` `:focus-visible` rings, native `<label for>` bindings, keyboard-navigable controls, and zero horizontal overflow at `390×844`.

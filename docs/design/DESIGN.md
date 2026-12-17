---
name: "Nabdbot — Material 3 Expressive Pulse"
description: "Arabic RTL-first Material 3 Expressive design system for Nabdbot, featuring a vivid electric-indigo pulse identity, deep ink dark mode, crisp daylight theme, high-contrast safety states, and accessible Arabic typography."
source: "Google Stitch project 14899747622793986677, exported 2026-12-17"
---

## Overview

Nabdbot (نبض بوت) is a native Android AI assistant built for decisive, trustworthy action in Arabic (RTL-first) with seamless English (LTR) support. The design system pairs **Material 3 Expressive** geometry—generous pill and squircle radii, layered tonal containers, and confident typographic scale—with a distinctive **Pulse Identity** anchored in electric indigo (`#2D3FE0`) and pulse teal (`#006B5E`).

- **Theme Polarity:** Supports both a crisp daylight theme (`light-*`) and a deep ink dark theme (`dark-*` grounded in `#0C1322`, never pure black). Screens include `dark:` variants alongside `light-` defaults so users can switch between light and deep ink effortlessly.
- **Safety & Accessibility First:** Approval, risk, and destructive states use dedicated high-contrast semantic tokens (`error`, `warning`, `success`) that are never masked by gradients, glassmorphism, or decorative badges. Every interactive target meets or exceeds `48px × 48px` for TalkBack and motor accessibility, with generous line heights for Arabic diacritics and system font scaling.

## Colors

The palette uses an electric **Pulse Indigo** primary (`#001BCA` / `#2D3FE0`) paired with a **Pulse Teal** secondary (`#006B5E`) for active agent states. **Deep Ink** (`#0C1322`) anchors dark surfaces, while **Alabaster Tint** (`#F9F9FF`) anchors light surfaces. Semantic danger (`#BA1A1A`), warning (`#9B4500`), and approval success (`#006D30`) are strictly reserved for risk levels, countdown urgency, and irreversible actions.

```yaml
colors:
  pulse-vivid: "#2D3FE0"
  pulse-teal: "#00796B"
  light:
    primary: "#001BCA"
    on-primary: "#FFFFFF"
    primary-container: "#2D3FE0"
    on-primary-container: "#FFFFFF"
    secondary: "#006B5E"
    on-secondary: "#FFFFFF"
    secondary-container: "#94F0DF"
    on-secondary-container: "#003730"
    tertiary: "#5200B5"
    on-tertiary: "#FFFFFF"
    tertiary-container: "#6C22DD"
    on-tertiary-container: "#FFFFFF"
    error: "#BA1A1A"
    on-error: "#FFFFFF"
    error-container: "#FFDAD5"
    on-error-container: "#410002"
    warning: "#9B4500"
    on-warning: "#FFFFFF"
    warning-container: "#FFDBCA"
    on-warning-container: "#331200"
    success: "#006D30"
    on-success: "#FFFFFF"
    success-container: "#95F8A7"
    on-success-container: "#00210A"
    background: "#F9F9FF"
    on-background: "#141B2B"
    surface: "#F9F9FF"
    surface-dim: "#D3DAEF"
    surface-bright: "#FFFFFF"
    surface-container-lowest: "#FFFFFF"
    surface-container-low: "#F1F3FF"
    surface-container: "#E9EDFF"
    surface-container-high: "#E1E8FD"
    surface-container-highest: "#DCE2F7"
    on-surface: "#141B2B"
    surface-variant: "#E1E1F5"
    on-surface-variant: "#454655"
    outline: "#5C5D6E"
    outline-variant: "#C5C5D8"
    inverse-surface: "#293040"
    inverse-on-surface: "#EDF0FF"
    inverse-primary: "#BDC2FF"
  dark:
    primary: "#BDC2FF"
    on-primary: "#00139F"
    primary-container: "#2D3FE0"
    on-primary-container: "#FFFFFF"
    secondary: "#7AD7C6"
    on-secondary: "#003730"
    secondary-container: "#005047"
    on-secondary-container: "#B5FFF0"
    tertiary: "#D2BBFF"
    on-tertiary: "#3F008E"
    tertiary-container: "#6C22DD"
    on-tertiary-container: "#FFFFFF"
    error: "#FFB4AB"
    on-error: "#690004"
    error-container: "#930009"
    on-error-container: "#FFDAD5"
    warning: "#FFB68E"
    on-warning: "#532200"
    warning-container: "#763300"
    on-warning-container: "#FFDBCA"
    success: "#79DB8D"
    on-success: "#003916"
    success-container: "#005323"
    on-success-container: "#C5FFCA"
    background: "#0C1322"
    on-background: "#DCE2F7"
    surface: "#0C1322"
    surface-dim: "#070E1D"
    surface-bright: "#323949"
    surface-container-lowest: "#070E1D"
    surface-container-low: "#141B2B"
    surface-container: "#191F2F"
    surface-container-high: "#232A3A"
    surface-container-highest: "#2E3545"
    on-surface: "#DCE2F7"
    surface-variant: "#454655"
    on-surface-variant: "#C5C5D8"
    outline: "#A4ABBF"
    outline-variant: "#454655"
    inverse-surface: "#DCE2F7"
    inverse-on-surface: "#141B2B"
    inverse-primary: "#2D3FE0"
```

## Typography

Arabic typography demands generous line-height (`1.45`–`1.65`) and open counters so connected letterforms, dots, and tashkeel remain crisp at any system font scale.

- **Headline (`Cairo`):** Expressive geometric Arabic + Latin typeface with strong horizontal rhythm for screen titles, greeting headers, and high-impact status banners.
- **Body (`Noto Sans Arabic`):** High-legibility UI workhorse engineered for sustained reading in chat streams, memory cards, and privacy disclosures.
- **Mono (`Source Code Pro`):** Tabular-numeral monospace for SHA-256 action hashes, 300-second countdown timers, and API destination paths.

```yaml
typography:
  display-lg: {fontFamily: "Cairo", fontSize: 40px, fontWeight: 800, lineHeight: 52px, letterSpacing: -0.25px}
  display-lg-mobile: {fontFamily: "Cairo", fontSize: 30px, fontWeight: 800, lineHeight: 40px, letterSpacing: 0px}
  headline-lg: {fontFamily: "Cairo", fontSize: 32px, fontWeight: 700, lineHeight: 44px, letterSpacing: 0px}
  headline-lg-mobile: {fontFamily: "Cairo", fontSize: 24px, fontWeight: 700, lineHeight: 34px, letterSpacing: 0px}
  headline-md: {fontFamily: "Cairo", fontSize: 22px, fontWeight: 700, lineHeight: 32px, letterSpacing: 0px}
  title-lg: {fontFamily: "Cairo", fontSize: 20px, fontWeight: 700, lineHeight: 28px, letterSpacing: 0px}
  title-md: {fontFamily: "Cairo", fontSize: 17px, fontWeight: 600, lineHeight: 26px, letterSpacing: 0px}
  body-lg: {fontFamily: "Noto Sans Arabic", fontSize: 16px, fontWeight: 400, lineHeight: 26px, letterSpacing: 0px}
  body-md: {fontFamily: "Noto Sans Arabic", fontSize: 15px, fontWeight: 400, lineHeight: 24px, letterSpacing: 0px}
  label-lg: {fontFamily: "Cairo", fontSize: 15px, fontWeight: 700, lineHeight: 22px, letterSpacing: 0px}
  label-md: {fontFamily: "Noto Sans Arabic", fontSize: 13px, fontWeight: 600, lineHeight: 18px, letterSpacing: 0px}
  label-sm: {fontFamily: "Noto Sans Arabic", fontSize: 12px, fontWeight: 600, lineHeight: 16px, letterSpacing: 0px}
  mono-md: {fontFamily: "Source Code Pro", fontSize: 14px, fontWeight: 600, lineHeight: 20px, letterSpacing: 0px}
  mono-sm: {fontFamily: "Source Code Pro", fontSize: 12px, fontWeight: 500, lineHeight: 18px, letterSpacing: 0px}
```

## Layout & Spacing

Designed for a `390px` Android mobile viewport, single-column fluid layout with `16px` horizontal page margins and a strict `4px` / `8px` spacing grid. Interactive touch targets must maintain at least `48px` height/width for TalkBack and accessibility compliance.

```yaml
spacing: {xs: 4px, sm: 8px, md: 12px, lg: 16px, xl: 24px, 2xl: 32px, section: 28px, page-margin: 16px}
```

## Elevation & Depth

Material 3 tonal layering rather than heavy drop shadows or frosted glass. Base canvas on `surface`; cards and chat bubbles on `surface-container-low`/`surface-container`; approval sheets on `surface-container-high` or `surface-container-lowest` with a crisp `1px` `outline-variant` border. No backdrop blur or glassmorphism on approval, risk, or danger cards.

## Shapes

- Primary and expressive cards: `rounded-2xl` (`24px`) or `rounded-xl` (`16px`).
- Buttons, mode toggles, risk badges: `rounded-full` pill geometry.
- Technical code/hash blocks: `rounded-md` (`12px`).

```yaml
rounded: {xs: 6px, sm: 8px, DEFAULT: 12px, md: 12px, lg: 16px, xl: 20px, 2xl: 24px, 3xl: 28px, full: 9999px}
```

## Motion & Micro-interaction

Spring-inspired and purposeful, honoring `prefers-reduced-motion`. Pulse heartbeat indicates active AI streaming or live agent execution only, never idle decoration. Approval and danger states are static, immediate, high-contrast, with zero distracting bounce or fade-out.

```yaml
motion:
  state-change: {duration: 120ms, delay: 0ms, timingFunction: cubic-bezier(0.2, 0, 0, 1)}
  surface-enter: {duration: 280ms, delay: 0ms, timingFunction: cubic-bezier(0.05, 0.7, 0.1, 1)}
  pulse-beat: {duration: 1400ms, delay: 0ms, timingFunction: ease-in-out}
```

See also `onboarding-motion-spec.md` in this folder for the onboarding sequence.

## Voice & Content Strategy

- Arabic RTL is primary; isolate LTR technical strings (hashes, URLs, emails).
- Tone: direct, respectful, transparent, action-oriented. Never hide what the agent is about to do.
- Action labels use explicit Arabic verb phrases naming the exact outcome (`الموافقة على التنفيذ`, `رفض الإجراء`, `إيقاف التنفيذ`, `حذف الحساب نهائياً`).
- Western Arabic numerals with tabular figures for countdowns, timestamps, and hashes.

## Components

Canonical component references from the Stitch project: Badge (`badge-numeric`, `badge-dot`), Button (`button-primary`, `button-icon`, `button-with-icon`), Card (`card-elevated`, `card-action`, `card-interactive`), Toggle (`toggle-standard`, `toggle-label`, `toggle-description`).

## Do's and Don'ts

- DO set RTL Arabic as default and isolate LTR technical strings.
- DO ensure every button, toggle, and list item has at least `48px` touch target height.
- DO render approval, risk, and danger states with high-contrast solid containers and explicit icons + labels.
- DON'T use backdrop blur or decorative gradients over approval cards, countdowns, or danger buttons.
- DON'T use arbitrary hex colors or generic palette colors outside these tokens.

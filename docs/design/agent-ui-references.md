# Agent UI & Motion References — Nabdbot

**Status:** Design & Engineering Reference (Pattern & Motion Inspiration Only)  
**Target Platform:** Android (`Kotlin + Jetpack Compose` + `Material 3 Expressive`)  
**Related Docs:** [`DESIGN.md`](./DESIGN.md) · [`motion-references.md`](./motion-references.md) · [`onboarding-motion-spec.md`](./onboarding-motion-spec.md)

---

## Policy: No Copied Code or Assets

All external UI and motion references listed here are strictly for **pattern, interaction, and visual-timing reference**.

- **No copied code or assets:** Do not copy source code, JSX/TSX components, CSS/SVG assets, brand icons, or bundled media from external repositories into Nabdbot.
- **Native Compose reimplementation:** Any adopted agent UI or micro-interaction pattern must be reimplemented from scratch in **Kotlin + Jetpack Compose**, adhering to Nabdbot's [`DESIGN.md`](./DESIGN.md) tokens, Arabic RTL-first layout (`LayoutDirection.Rtl` with BiDi/LTR isolation for technical strings), TalkBack accessibility (`>= 48.dp` touch targets), reduced-motion support, and the **Zero-Motion Safety Zone** for approval, risk, countdown (`300s`), and `action_hash` content.

---

## Installed / Integrated References

| Reference | License | Role & Scope | Integration Status in Nabdbot |
| :--- | :--- | :--- | :--- |
| **affectui** | `MIT` | Agent UI patterns for **approvals**, **execution traces**, and **tool calls** (React reference) | Cloned in animation tools as a design/pattern reference to reimplement natively in Jetpack Compose; **no copied code/assets** |
| **ui-moments** | `MIT` | Micro-interactions gallery reference for component feedback, transitions, and interaction polish | Reference gallery only for studying interaction feel and timing; **no copied code/assets** |
| **Lottie Android (`com.airbnb.android:lottie-compose:6.7.1`)** | `Apache-2.0` | Compose runtime for future Nabdbot mascot and icon animations | Integrated as a Gradle dependency in [`android/app/build.gradle.kts`](../../android/app/build.gradle.kts); **UI code not modified yet** |

---

## Notes by Reference

### 1. `affectui` (MIT)
- **Purpose:** Reference for structuring agentic interaction states—specifically human-in-the-loop **approvals**, step-by-step **traces**, and **tool call** status cards.
- **Nabdbot Adaptation Rules:**
  - Reimplement patterns natively in Jetpack Compose (do not port React markup or CSS directly).
  - Keep Nabdbot approval safeguards strictly intact: approval risk badges, `300s` countdown, `action_hash`, scopes/destinations, and approve/reject actions remain high-contrast and zero-motion.

### 2. `ui-moments` (MIT)
- **Purpose:** Micro-interactions gallery reference for inspecting tactile feedback, state transitions, and subtle motion cues.
- **Nabdbot Adaptation Rules:**
  - Extract interaction principles only; map timings to Nabdbot's `DESIGN.md` motion tokens (`120 ms` state-change, `280 ms` surface-enter, `1400 ms` active pulse-beat) and obey `ANIMATOR_DURATION_SCALE == 0f`.

### 3. Lottie Android `6.7.1` (`com.airbnb.android:lottie-compose:6.7.1`, Apache-2.0)
- **Purpose:** Provides native Compose Lottie rendering (`lottie-compose`) for future original Nabdbot mascot and icon animations.
- **Current State:** Declared in [`android/app/build.gradle.kts`](../../android/app/build.gradle.kts) only. No Lottie JSON assets or UI screen changes have been added yet.

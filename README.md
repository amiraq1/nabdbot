# Nabdbot

**الحالة / Status:** `Candidate v1.3` — المرحلة 0 (تأسيس المستودع والحوكمة فقط / Phase 0: Foundation & Governance Only)  
**المرجع الأساسي / Primary Spec:** [`docs/PRD-v1.3.md`](docs/PRD-v1.3.md)

---

## نظرة عامة (AR)

**Nabdbot** هو تطبيق أندرويد مستقل للذكاء الاصطناعي المساعد يدعم العربية (`RTL`) أولاً والإنجليزية (`LTR`) بشكل أصيل، ويعتمد معمارية عميل-خادم آمنة بمبدأ **الأمن الافتراضي (`Secure-by-Default`)** و**الفشل المغلق (`Fail-Closed`)**:

- **عميل أندرويد مستقل (`android/`):** Kotlin + Jetpack Compose، تخزين عبر Keystore، Google Credential Manager + ID Token مع تحقق خادمي، وبث SSE عبر ترويسة `X-SSE-Ticket`.
- **الخادم الخلفي (`backend/`):** Python FastAPI Modular Monolith، يضم `Policy Engine` (`discussion` / `execute`)، و`Model Gateway` المالك للحصص الذرية ومنع التحويل الصامت للمدفوع، وسجل تدقيق ثنائي الطور (`intent`/`outcome`).
- **المعالج غير المتزامن (`worker/`):** تنفيذ مهام الوكيل (`Outbox` / `Queue`) ضمن سقف `600s`، والتحقق الذري من الموافقات (`SELECT FOR UPDATE` + `action_hash` + `idempotency_key`).
- **البنية التحتية (`infra/`):** خادم عكسي (`Caddy/Nginx`)، وكيل خروج شبكي معزول (`Egress Proxy`) ضد SSRF، وقاعدة بيانات `PostgreSQL` مع `FORCE ROW LEVEL SECURITY` وفصل الأدوار.

## Overview (EN)

**Nabdbot** is a standalone Android AI assistant (Arabic `RTL`-first and native English `LTR`) built on a client-server, secure-by-default, fail-closed architecture separating the Android UI from agent orchestration, OIDC token exchange, policy enforcement, model quota governance, and outbound web egress.

---

## هيكل المستودع / Repository Structure

- [`docs/PRD-v1.3.md`](docs/PRD-v1.3.md) — وثيقة متطلبات المنتج والخطة الهندسية الشاملة (`Candidate v1.3`)
- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) — حدود الثقة والمكونات والتهديدات وضوابط `SEC-01..14`
- [`docs/adr/`](docs/adr/) — سجلات القرارات المعمارية (`ADR-001` .. `ADR-009`)
- [`config/timings.json`](config/timings.json) و [`config/timings.schema.json`](config/timings.schema.json) — عقد التوقيتات والحدود الصارم
- [`android/README.md`](android/README.md) — مسؤوليات وحدود وممنوعات عميل أندرويد
- [`backend/README.md`](backend/README.md) — مسؤوليات وحدود وممنوعات الخادم الخلفي
- [`worker/README.md`](worker/README.md) — مسؤوليات وحدود وممنوعات المعالج غير المتزامن
- [`infra/README.md`](infra/README.md) — مسؤوليات وحدود وممنوعات البنية التحتية والشبكة وPostgreSQL
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — بوابات CI الأمنية والتأسيسية الست (`timings-contract`, `gitleaks`, `semgrep`, `trivy-fs`, `db-rls-security`, `python-unit-tests`: فحص `timings.json`، `Gitleaks`، `Semgrep`، `Trivy fs`، اختبارات `PostgreSQL / FORCE RLS`، واختبارات Python القياسية الصارمة)

---

## بوابة الانطلاق (`Go / No-Go Gate`)

**لا ينتقل المشروع من حالة `Candidate v1.3` إلى التنفيذ الكامل لمراحل MVP إلا بعد استيفاء الشروط الخمسة التالية:**

1. **اعتماد المالك لوثيقة `v1.3`:** اعتماد [`docs/PRD-v1.3.md`](docs/PRD-v1.3.md) (شاملاً سجل التغييرات، وضوابط `SEC-01..14`، وخطة الـ `6 PRs` الأمنية دون دمج تلقائي، وقيم `ADR-003..006` المقترحة).
2. **إغلاق `ADR-007` (مفتوح):** تسمية الخادم السحابي الفعلي وتوثيق اختبار موارده (`CPU/RAM/Disk/Network`)؛ استضافة `0.5 vCPU / 512MB` مرفوضة بمفردها للمكدس الكامل.
3. **إغلاق `ADR-008` (مفتوح):** اختيار مزود الذكاء الاصطناعي المجاني الأول والاحتياطي وتوثيق حدود `RPM/TPM/RPD` المختبرة عملياً تحت `Model Gateway`.
4. **جاهزية بوابات CI الإلزامية:** تفعيل اختبارات `PostgreSQL` الحقيقي، وفحص `RLS`، و`Semgrep`، و`Gitleaks`، و`Trivy`، و`SCA`، وفحص `APK` الساكن، و`SBOM`، ومسار التوقيع المنفصل.
5. **الالتزام الكامل بالتحقق:** عدم التنازل عن أي من اختبارات `TC-SEC-01..48` أو معايير قبول MVP الـ `13` عند الإطلاق.

> **Go / No-Go Summary (EN):** Transition from `Candidate v1.3` to full MVP execution is blocked until owner sign-off on `PRD-v1.3.md`, closure of open `ADR-007` (cloud host sizing/naming) and `ADR-008` (empirically tested free-tier AI providers), readiness of all mandatory CI security gates, and zero waivers on `TC-SEC-01..48` and the 13 MVP acceptance criteria.

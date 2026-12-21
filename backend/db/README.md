# أمان قاعدة البيانات والهجرات (`PR-1` — `SEC-01`، و`PR-2` — `SEC-04`/`SEC-07`، و`PR-3` — `SEC-02`/`SEC-09`، و`PR-5` — `SEC-05`/`SEC-13`)

تُطبّق هذه الهجرات عزل البيانات الصلب (`FORCE ROW LEVEL SECURITY`) وفصل الأدوار في PostgreSQL وفق [`docs/PRD-v1.3.md`](../../docs/PRD-v1.3.md) (الأقسام `6.1`، `6.2`، `6.4`، `6.5`، `6.6`، `8`، و`TC-SEC-31`، `TC-SEC-32`، `TC-SEC-33`، `TC-SEC-36` بما يشمل `TC-SEC-36a` و`TC-SEC-36b`، و`TC-SEC-37`، `TC-SEC-39`، `TC-SEC-40`، `TC-SEC-42`، `TC-SEC-44`، `TC-SEC-47`)، مع الالتزام بـ [`ADR-003`](../../docs/adr/ADR-003-session-token-lifetimes.md) و[`ADR-004`](../../docs/adr/ADR-004-data-retention-and-account-purge.md) و[`ADR-006`](../../docs/adr/ADR-006-oidc-scopes-mvp-boundary.md) و[`ADR-008`](../../docs/adr/ADR-008-free-ai-providers.md) و[`config/timings.json`](../../config/timings.json).

---

## 1. ترتيب تطبيق الهجرات (`Migration Order`)

يجب تطبيق ملفات SQL بالترتيب الصارم الآتي (باستخدام `ON_ERROR_STOP=1`):

1. [`migrations/0001_roles.sql`](migrations/0001_roles.sql) — يُنفّذ بصلاحية تهيئة القاعدة (مثل مسؤول النشر) لإنشاء الأدوار الخمسة بدون صلاحيات `SUPERUSER` أو `BYPASSRLS` أو `CREATEDB` أو `CREATEROLE`، وبلا كلمات مرور داخل الملف.
2. [`migrations/0002_core_tables.sql`](migrations/0002_core_tables.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإنشاء الجداول الأساسية (`users`, `conversations`, `messages`, `agent_runs`, `approvals`, `memories`, `tools`, `audit_log`) وقيودها وفهارسها.
3. [`migrations/0003_rls.sql`](migrations/0003_rls.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتفعيل `ENABLE` و`FORCE ROW LEVEL SECURITY` على الجداول الحساسة وتطبيق الصلاحيات الدقيقة لكل دور.
4. [`migrations/0004_auth_sessions.sql`](migrations/0004_auth_sessions.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإنشاء جداول المصادقة والجلسات (`identities`, `oidc_auth_challenges`, `sessions`, `refresh_tokens`) مع `ENABLE` و`FORCE ROW LEVEL SECURITY` وسياسات الفشل المغلق وصلاحيات `nabdbot_app` الدقيقة (بلا وصول لـ `nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin`) ودوال `SECURITY INVOKER` مقيدة `search_path` للاستهلاك الذري لتحدي OIDC وتدوير `refresh_token` وإبطال الجلسة.
5. [`migrations/0005_approvals_gateway.sql`](migrations/0005_approvals_gateway.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتشديد دورة حياة `approvals` (منع تعديل اللقطة الجامدة و`action_hash` وبقية الحقول الثابتة، وإضافة دوال `SECURITY INVOKER` مقيدة `search_path` ومحصورة التنفيذ في `nabdbot_app`: `decide_approval` و`consume_approval` و`expire_approvals`)، وإنشاء سجل مزودي النماذج `model_providers` (بمزود `nomask/solar-mini-4-5` الأساسي المفعّل بحد `50 RPM / 2,000,000 TPM`، و`cloudflare/gpt-oss-120b` معطّلاً لحين إعادة فحص المصادقة، و`nvidia/kimi-k3.1-pro` احتياطياً ثانياً وفق `ADR-008`) وجدول سياسة البوابة `model_gateway_config` بقيد `CHECK (allow_paid_fallback = false)`، وجدول `usage_quotas` بـ `ENABLE` و`FORCE ROW LEVEL SECURITY` وروابط مركبة آمنة مع دالتي `reserve_model_quota` (حجز ذري عبر `INSERT ... ON CONFLICT DO UPDATE` للنافذتين `minute`/`day`) و`settle_model_quota`.
6. [`migrations/0006_audit_recovery.sql`](migrations/0006_audit_recovery.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتوسيع `audit_log` بسلسلة التجزئة SHA-256 (`prev_hash`، `entry_hash` بقيود regex سداسية عشرية، `sequence`) وربط `intent`/`outcome`/`unresolved` عبر `correlation_id`، وإضافة دالتي `record_audit_intent` و`record_audit_outcome` ومشاهد `security_invoker=true` لكشف التلاعب (`audit_log_chain_verification`) وقائمة الحالات غير المحسومة (`audit_unresolved_intents`)؛ وإنشاء جدول `run_events` (بـ `FORCE RLS` واحتفاظ `7` أيام)، وجدول `outbox` (بـ `FORCE RLS` وFK مركب مع `agent_runs` ودالتي `claim_outbox` بـ `FOR UPDATE SKIP LOCKED` و`complete_outbox` حصرياً لـ `nabdbot_worker`)، وجدول `deleted_accounts_tombstone` الخالي من PII (`user_id_hash`, `deleted_at`, `purge_after`)، ودوال التطهير الإدارية المحمية بحراس صريحين (`purge_run_events` بحد أدنى `7` أيام، `purge_audit_log` بحد أدنى `180` يوماً حصرياً لـ `nabdbot_admin` مع `p_confirm = true`)، ودالة `delete_user_account` لحذف بيانات المستخدم تتابعياً وإدراج الـ tombstone في معاملة واحدة بصورة متكررة الآمنة (`idempotent`).
7. [`migrations/0007_audit_hardening.sql`](migrations/0007_audit_hardening.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإغلاق ثغرات التدقيق المضاد: سحب `INSERT` المباشر على `audit_log` (وتقدم `audit_log_id_seq`) من `nabdbot_app` و`nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin` وتحويل `record_audit_intent`/`record_audit_outcome` إلى `SECURITY DEFINER` مملوكة لـ `nabdbot_owner` مع تثبيت `search_path` والتحقق الصارم من `app.current_user_id` (`H1`)؛ وإضافة جدول `audit_checkpoints` بـ `FORCE RLS` وتحديث `purge_audit_log` لكتابة نقطة ارتكاز قبل الحذف وتحديث `audit_log_chain_verification` لكشف السلاسل المقتطعة (`truncated_chain`) عند `sequence > 1` بلا نقطة ارتكاز مطابقة (`H2`)؛ وسحب `DELETE` المباشر على `users` من `nabdbot_app` لحصر الحذف في `delete_user_account` (`M1`)؛ وتعمية سجلات التدقيق المحتفظ بها عند حذف الحساب (`user_id = NULL`، `anonymized = true`، `chain_id` عشوائي معزول لكل حساب محذوف، تنظيف مفاتيح PII من `metadata` عبر `scrub_audit_metadata`، وإعادة ربط سلسلة التجزئة انطلاقاً من نقطة الارتكاز أو الصفر على الحقول المعماة لتبقى السلسلة قابلة للتحقق) (`M2`)؛ وإضافة مشغّل حالة `outbox` لمنع إعادة إحياء `delivered`/`failed` إلى `pending` وإلزام `complete_outbox` بمطابقة `lease_owner`/`lease_token` وصلاحية الإيجار (`M3`).
8. [`migrations/0008_outbox_hardening.sql`](migrations/0008_outbox_hardening.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإغلاق تجاوز الوصول المباشر لجدول `outbox`: سحب `UPDATE` و`DELETE` المباشرين على `public.outbox` من `PUBLIC` و`nabdbot_app` و`nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin` مع الإبقاء على `SELECT`/`INSERT` حسب الحاجة تحت `FORCE RLS`، وتحويل `claim_outbox` و`complete_outbox` إلى `SECURITY DEFINER` مملوكة لـ `nabdbot_owner` مع تثبيت `search_path = pg_catalog, public`، وحصر `EXECUTE` في `nabdbot_worker` فقط مع التحقق الصريح من عضوية `session_user` في `nabdbot_worker`.
9. [`migrations/0009_approval_state_machine.sql`](migrations/0009_approval_state_machine.sql) — يفرض انتقالات الموافقة عبر مشغّلات ودوال دورة حياة `SECURITY DEFINER`، مع منع DML المباشر لأدوار التشغيل.
10. [`migrations/0010_production_backend_foundation.sql`](migrations/0010_production_backend_foundation.sql) — يضيف أعمدة مزوّد النموذج، وعمود `code_challenge` القديم للتوافق (غير مستخدم في Credential Manager)، وجدول `sse_tickets` مع `FORCE RLS` وسياسة lookup ضيقة لتذاكر SSE أحادية الاستخدام.
11. [`migrations/0011_worker_runtime_security.sql`](migrations/0011_worker_runtime_security.sql) — يضيف اكتشافاً محدوداً لمستأجري outbox، ويسمح باستدعاء دوال التدقيق المقيّدة بسياق المستأجر من العامل دون كتابة مباشرة إلى `audit_log`، ويضيف `finalize_worker_run` لتحديث التشغيل وإضافة الحدث ضمن وظيفة مقيّدة بدور العامل.
12. [`migrations/0012_deleted_oidc_identity_tombstones.sql`](migrations/0012_deleted_oidc_identity_tombstones.sql) — يحتفظ ببصمة SHA-256 فقط لهوية Google المحذوفة لمنع إنشاء حساب جديد بالهوية نفسها، بلا تخزين subject خام أو مسار purge.
13. [`migrations/0013_security_floor_state.sql`](migrations/0013_security_floor_state.sql) — ينشئ حالة Security Floor singleton ويفرض بدء `seq` عند 1، زيادته بمقدار واحد، وعدم خفض `min_version_code`.
14. [`migrations/0014_worker_login_set_privileges.sql`](migrations/0014_worker_login_set_privileges.sql) — يحدّث فحوص عضوية worker gated لاستخدام صلاحية `SET ROLE` المطلوبة لتسجيل دخول `NOINHERIT`، مع إبقاء grants الحالية.
15. [`migrations/0015_oidc_token_challenges.sql`](migrations/0015_oidc_token_challenges.sql) — يسمح بـ`redirect_uri = NULL` في تحديات Credential Manager، مع إبقاء الأعمدة القديمة للتوافق وعدم طلب redirect في تدفق ID-token.

توثّق [`queries/auth_rotation.sql`](queries/auth_rotation.sql) أنماط تحدي Credential Manager واستهلاكه الذري والتحقق المباشر من Google ID Token، إضافة إلى تدوير رموز التحديث (`SELECT ... FOR UPDATE`) وكشف إعادة الاستخدام وإبطال العائلة.

> **ملاحظة الأسرار:** لا يحتوي المستودع أي كلمات مرور أو سلاسل اتصال حقيقية. تُنشأ حسابات الدخول أو تُضبط كلمات المرور خارج المستودع عبر مدير الأسرار أو متغيرات البيئة في بيئة التشغيل.

---

## 2. نموذج الأدوار وفصل الصلاحيات

| الدور | الغرض | القيود والصلاحيات |
| :--- | :--- | :--- |
| **`nabdbot_owner`** | مالك الجداول ومنفذ الهجرات | يملك الجداول، `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. لا يتجاوز RLS بسبب `FORCE ROW LEVEL SECURITY`، ولا يحذف من `audit_log` إلا عبر `app.retention_purge = 'true'` وعمر `> 180` يوماً، ولا يحدّث أعمدة التعمية في `audit_log` إلا عبر `app.account_deletion = 'true'` أثناء `delete_user_account`. |
| **`nabdbot_app`** | دور تطبيق الخادم (FastAPI) | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. وصول مقيد بـ RLS للجداول المملوكة للمستخدم (`users` `SELECT`/`INSERT`/`UPDATE` فقط بلا `DELETE`؛ `identities`, `sessions` CRUD؛ `oidc_auth_challenges`, `refresh_tokens`, `usage_quotas` `SELECT`/`INSERT`/`UPDATE` فقط بلا `DELETE`؛ `outbox`, `run_events` `SELECT`/`INSERT` فقط بلا `UPDATE`/`DELETE`؛ وتنفيذ دوال المصادقة والموافقات والحصص `SECURITY INVOKER` ودوال `SECURITY DEFINER` الحصرية `record_audit_intent` و`record_audit_outcome` و`delete_user_account`)، و`SELECT` فقط على `tools` و`model_providers` و`model_gateway_config` و`audit_log` و`audit_checkpoints` ومشاهد التدقيق (ممنوع `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` المباشر على `audit_log` أو `UPDATE`/`DELETE` المباشر على `outbox` أو `DELETE` المباشر على `users` أو الوصول لـ `deleted_accounts_tombstone` أو دوال `outbox`/`purge_*`). |
| **`nabdbot_worker`** | دور العامل غير المتزامن | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. يقرأ `approvals` و`users` و`tools` و`model_providers` و`model_gateway_config` و`audit_log` تحت RLS، ويقرأ/يدرج في `run_events` و`outbox` دون `UPDATE`/`DELETE` مباشر. ينفّذ فقط الدوال المقيّدة: `request_approval`, `consume_approval`, `expire_approvals`, `discover_outbox_tenants`, `claim_outbox`, `complete_outbox`, `record_audit_intent`, `record_audit_outcome`, و`finalize_worker_run`؛ جميعها تتحقق من دور الجلسة وسياق المستأجر حيث يلزم. لا يستطيع اتخاذ قرار موافقة، أو تعديل جداول الموافقات مباشرة، أو الوصول لجداول المصادقة/الجلسات أو `usage_quotas` أو `deleted_accounts_tombstone` أو `audit_checkpoints` أو `delete_user_account`/`purge_*`. |
| **`nabdbot_audit`** | دور التدقيق والمراجعة | `SELECT` فقط على `audit_log` و`audit_checkpoints` و`audit_unresolved_intents` و`audit_log_chain_verification` وتنفيذ `compute_audit_entry_hash`؛ ممنوع عليه `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`، وبلا أي صلاحية على جداول المستخدمين أو المصادقة/الجلسات أو `tools` أو `outbox` أو `run_events` أو `deleted_accounts_tombstone` أو جداول/دوال `Model Gateway`. |
| **`nabdbot_admin`** | الدور الإداري للأدوات والنماذج والاحتفاظ | `SELECT`/`INSERT`/`UPDATE`/`DELETE` على `tools` و`model_providers`، و`SELECT`/`UPDATE` على `model_gateway_config` (مع بقاء قيد `allow_paid_fallback = false` ملزماً للجميع)، و`SELECT` فقط على `deleted_accounts_tombstone`، وتنفيذ دالتي التطهير `purge_run_events` (`>= 7` أيام) و`purge_audit_log` (`>= 180` يوماً) بحراس التأكيد الصريح (`p_confirm = true`)؛ بلا أي صلاحية قراءة أو تعديل مباشرة على جداول المستخدمين أو المصادقة/الجلسات أو `usage_quotas` أو `outbox` أو `run_events` أو `audit_log`. |

> **الأسماء المرجعية المعتمدة للأدوار (`Canonical Role Naming`):** تعد أسماء `nabdbot_owner` و`nabdbot_app` و`nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin` هي الأسماء الرسمية المعتمدة في قاعدة البيانات والهجرات والاختبارات (مقابل الأسماء التصورية السابقة في وثائق التصميم مثل `db_owner` و`app_user` و`admin_role` و`audit_reader`/`audit_admin`).

---

## 3. قاعدة `SET LOCAL` داخل معاملة قصيرة ودلالة الفشل المغلق (`Fail-Closed`)

* يفتح التطبيق والعامل معاملة قصيرة (`BEGIN ... COMMIT/ROLLBACK`) ويضبطان في بدايتها:
  ```sql
  SET LOCAL app.current_user_id = '<authenticated-user-uuid>';
  ```
* **ممنوع** استخدام `SET app.current_user_id` على مستوى الجلسة؛ لأن تجمع الاتصالات (`Connection Pool` / `PgBouncer`) يعيد استخدام الاتصال نفسه لطلبات لاحقة، ما يسبب تسرب سياق بين مستخدمين.
* `SET LOCAL` ينتهي أثره تلقائياً عند `COMMIT` أو `ROLLBACK`.
* **الفشل المغلق (`Fail-Closed`):** تعتمد سياسات RLS على `NULLIF(current_setting('app.current_user_id', true), '')::uuid` (و`app.oidc_state_hash` لتحديات OIDC قبل الهوية، إضافةً إلى سياسات `SELECT`-فقط ضيقة عبر `app.oidc_provider`/`app.oidc_provider_subject` و`app.refresh_token_hash` لحل `user_id` قبل تثبيت `app.current_user_id`). عند غياب الهوية أو فراغها ترجع الاستعلامات **صفر صفوف** وتُرفض عمليات الكتابة صراحةً؛ وعند تمرير نص غير UUID يفشل التحويل فوراً.
* **دلالة الفشل المغلق في التدقيق (`SEC-05`):** دوال `record_audit_intent` و`record_audit_outcome` المملوكة لـ `nabdbot_owner` متاحة لـ `nabdbot_app` و`nabdbot_worker` فقط، وتتحقق من دور الجلسة وسياق `app.current_user_id` وصحة المدخلات ووجود `intent` مقابل قبل كتابة النتيجة. يكتب العامل استهلاك الموافقة و`intent` في المعاملة نفسها؛ إذا فشل التدقيق تُلغى المعاملة ولا يُستدعى handler. وإذا نجح الأثر الخارجي وتعذر تسجيل `outcome`، تُقفل الحالة كـ `unresolved` ويُمنع التكرار التلقائي. تمنع الصلاحيات الكتابة المباشرة إلى `audit_log` وتبقى سلسلة `prev_hash`/`entry_hash` ونقاط الارتكاز `audit_checkpoints` قابلة للتحقق؛ كما تُعمّى سجلات التدقيق المحفوظة عند حذف الحساب عبر `delete_user_account`.

---

## 4. قاعدة «العميل لا يحدد `user_id`»

* تُنفّذ استعلامات التطبيق والعامل داخل معاملة قصيرة مع ضبط هوية المستأجر محلياً؛ لا يمتلك العامل كتابة مباشرة إلى `audit_log` أو تحديثاً مباشراً لـ `agent_runs`، بل يستخدم دوالاً مقيّدة بدور الجلسة وسياق المستأجر.

* لا يقبل أي مسار API أو معالج مهام حقل `user_id` من جسم الطلب أو معلمات الاستعلام أو الترويسات المرسلة من العميل.
* يُستخرج `user_id` حصراً من الجلسة الموثقة على الخادم (أو من سجل المهمة الموثق في العامل) قبل ضبط `SET LOCAL app.current_user_id`.

---

## 5. تشغيل اختبارات العزل محلياً

تعتمد اختبارات [`../tests/db/test_rls_isolation.py`](../tests/db/test_rls_isolation.py) و[`../tests/db/test_auth_sessions.py`](../tests/db/test_auth_sessions.py) و[`../tests/db/test_approvals_gateway.py`](../tests/db/test_approvals_gateway.py) و[`../tests/db/test_audit_recovery.py`](../tests/db/test_audit_recovery.py) على `pytest` و`psycopg` ومتغيرات البيئة الآتية:

* `NABDBOT_TEST_OWNER_DSN`
* `NABDBOT_TEST_APP_DSN`
* `NABDBOT_TEST_WORKER_DSN`
* `NABDBOT_TEST_AUDIT_DSN`
* `NABDBOT_TEST_ADMIN_DSN`
* `NABDBOT_TEST_SUPERUSER_DSN` (اختياري لاختبارات تبديل الدور المباشر وتنظيف السجلات والتحقق من كشف التلاعب في بيئة الاختبار المحلية)

لتشغيل دورة اختبار معزولة عبر Docker بكلمات مرور عشوائية للجلسة:

```bash
./backend/tests/db/run_local.sh
```

عند ضبط `NABDBOT_STRICT_DB_TESTS=1` (كما في CI)، يفشل التشغيل صراحةً (`exit 1` / `pytest.fail`) بدلاً من التخطي إذا كان `docker` أو `pytest` أو `psycopg` أو أي من متغيرات `NABDBOT_TEST_*_DSN` المطلوبة مفقوداً.

## Approval lifecycle (migration 0009)

State machine (enforced by triggers for every role, including the owner):

```
pending  -> approved | rejected | expired
approved -> consumed | expired
rejected, expired, consumed are terminal
```

Runtime roles hold only `SELECT` on `public.approvals` (still under `FORCE ROW LEVEL SECURITY`). Rows are created pending-only by trigger. All transitions go through `SECURITY DEFINER` functions owned by `nabdbot_owner` with `search_path = pg_catalog, public, pg_temp`, schema-qualified references, no dynamic SQL, `REVOKE ALL ... FROM PUBLIC`, and an explicit `app.current_user_id` requirement (error `42501` when missing). The owner role stays bound by FORCE RLS, so the functions cannot cross users.

| Function | EXECUTE granted to | Effect |
|---|---|---|
| `request_approval(...)` | `nabdbot_worker` | Creates a PENDING card with a 300 s TTL after validating run ownership/mode and the tool registry entry |
| `decide_approval(id, decision, action_hash)` | `nabdbot_app` | Approve/reject a pending, unexpired card whose hash matches |
| `consume_approval(id, hash, run, step, tool, schema_version, connector, destination, payload, idempotency_key)` | `nabdbot_worker` | Exactly-once execution authorization for an `approved`, unexpired card; every binding is compared with the stored immutable values, and tool policy is revalidated at consumption time (tool enabled, still `requires_approval`, `'execute' = ANY(allowed_modes)`, schema version unchanged, run still live) |
| `expire_approvals()` | `nabdbot_worker` | Moves only `pending`/`approved` cards whose `expires_at` has already passed to `expired` |

| Role | approvals table | request | decide | consume/expire |
|---|---|---|---|---|
| `nabdbot_app` | SELECT | no | yes | no |
| `nabdbot_worker` | SELECT | yes | no | yes |
| `nabdbot_audit`, `nabdbot_admin` | none | no | no | no |
| `nabdbot_owner` (migration/definer owner) | owner | n/a | n/a | n/a |

### Worker permissions (explicitly approved scope)

`nabdbot_worker` MAY:
- `request_approval`: create **pending** approval cards only (never any other status).
- `consume_approval`: consume **approved, unexpired** cards only, exactly once.
- `expire_approvals`: expire cards whose expiration time has already passed.
- `SELECT` its own user's approvals (RLS).

`nabdbot_worker` MUST NOT, and the database enforces that it cannot:
- execute `decide_approval` (no approving or rejecting, so no self-approval);
- `INSERT`, `UPDATE`, `DELETE` or `TRUNCATE` `public.approvals` directly;
- resurrect a terminal approval or perform any transition outside the state machine above;
- hold any additional administrative privilege (no ownership, `SUPERUSER`, `BYPASSRLS`, or access to `tools` writes).

All of this sits behind the existing `FORCE ROW LEVEL SECURITY` and `SECURITY DEFINER` restrictions. These are verified with real login roles in `backend/tests/db/test_approval_state_machine.py`.

Outcome codes returned by `consume_approval`: `consumed`, `already_consumed`, `not_found`, `not_approved`, `rejected`, `expired`, `action_hash_mismatch`, `binding_mismatch`, `tool_not_permitted`, `run_not_eligible`. A rejected request never changes the card, except lazy expiry.

**الحالة الحالية للعامل:** يعيد العامل حساب `nabdbot-action-hash-v1` من لقطة الوسيطات المعتمدة ويقارنها بالتجزئة المخزنة، ثم يستهلك الموافقة ويسجل `intent` قبل استدعاء أي handler. تُختبر هذه الدورة واستهلاك outbox في `worker/tests/` و`backend/tests/db/test_production_api.py`. لكن `worker/__main__.py` لا يسجّل handlers إنتاجية بعد ولا يوجد Egress Proxy في المستودع؛ لذلك تُعاد جدولة الأحداث ذات الأدوات غير المسجّلة ولا يحدث أي اتصال ويب مباشر أو أثر خارجي. تبقى دوال الحصص (`reserve_model_quota`, `settle_model_quota`) ضمن مسار تطبيق API ولا يمنح العامل صلاحية عليها.

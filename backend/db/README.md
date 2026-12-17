# أمان قاعدة البيانات والهجرات (`PR-1` — `SEC-01`، و`PR-2` — `SEC-04`/`SEC-07`، و`PR-3` — `SEC-02`/`SEC-09`)

تُطبّق هذه الهجرات عزل البيانات الصلب (`FORCE ROW LEVEL SECURITY`) وفصل الأدوار في PostgreSQL وفق [`docs/PRD-v1.3.md`](../../docs/PRD-v1.3.md) (الأقسام `6.1`، `6.2`، `6.4`، `6.5`، `6.6`، `8`، و`TC-SEC-32`، `TC-SEC-33`، `TC-SEC-36` بما يشمل `TC-SEC-36a` و`TC-SEC-36b`، و`TC-SEC-37`، و`TC-SEC-39`، و`TC-SEC-42`، و`TC-SEC-44`)، مع الالتزام بـ [`ADR-003`](../../docs/adr/ADR-003-session-token-lifetimes.md) و[`ADR-006`](../../docs/adr/ADR-006-oidc-scopes-mvp-boundary.md) و[`ADR-008`](../../docs/adr/ADR-008-free-ai-providers.md) و[`config/timings.json`](../../config/timings.json).

---

## 1. ترتيب تطبيق الهجرات (`Migration Order`)

يجب تطبيق ملفات SQL بالترتيب الصارم الآتي (باستخدام `ON_ERROR_STOP=1`):

1. [`migrations/0001_roles.sql`](migrations/0001_roles.sql) — يُنفّذ بصلاحية تهيئة القاعدة (مثل مسؤول النشر) لإنشاء الأدوار الخمسة بدون صلاحيات `SUPERUSER` أو `BYPASSRLS` أو `CREATEDB` أو `CREATEROLE`، وبلا كلمات مرور داخل الملف.
2. [`migrations/0002_core_tables.sql`](migrations/0002_core_tables.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإنشاء الجداول الأساسية (`users`, `conversations`, `messages`, `agent_runs`, `approvals`, `memories`, `tools`, `audit_log`) وقيودها وفهارسها.
3. [`migrations/0003_rls.sql`](migrations/0003_rls.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتفعيل `ENABLE` و`FORCE ROW LEVEL SECURITY` على الجداول الحساسة وتطبيق الصلاحيات الدقيقة لكل دور.
4. [`migrations/0004_auth_sessions.sql`](migrations/0004_auth_sessions.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإنشاء جداول المصادقة والجلسات (`identities`, `oidc_auth_challenges`, `sessions`, `refresh_tokens`) مع `ENABLE` و`FORCE ROW LEVEL SECURITY` وسياسات الفشل المغلق وصلاحيات `nabdbot_app` الدقيقة (بلا وصول لـ `nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin`) ودوال `SECURITY INVOKER` مقيدة `search_path` للاستهلاك الذري لتحدي OIDC وتدوير `refresh_token` وإبطال الجلسة.
5. [`migrations/0005_approvals_gateway.sql`](migrations/0005_approvals_gateway.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتشديد دورة حياة `approvals` (منع تعديل اللقطة الجامدة و`action_hash` وبقية الحقول الثابتة، وإضافة دوال `SECURITY INVOKER` مقيدة `search_path` ومحصورة التنفيذ في `nabdbot_app`: `decide_approval` و`consume_approval` و`expire_approvals`)، وإنشاء سجل مزودي النماذج `model_providers` (بمزود `nomask/solar-mini-4-5` الأساسي المفعّل بحد `50 RPM / 2,000,000 TPM`، و`cloudflare/gpt-oss-120b` معطّلاً لحين إعادة فحص المصادقة، و`nvidia/kimi-k3.1-pro` احتياطياً ثانياً وفق `ADR-008`) وجدول سياسة البوابة `model_gateway_config` بقيد `CHECK (allow_paid_fallback = false)`، وجدول `usage_quotas` بـ `ENABLE` و`FORCE ROW LEVEL SECURITY` وروابط مركبة آمنة مع دالتي `reserve_model_quota` (حجز ذري عبر `INSERT ... ON CONFLICT DO UPDATE` للنافذتين `minute`/`day`) و`settle_model_quota`.

توثّق [`queries/auth_rotation.sql`](queries/auth_rotation.sql) أنماط المعاملات القياسية لـ `OIDC` والتدوير الذري لرموز التحديث (`SELECT ... FOR UPDATE`) وكشف إعادة الاستخدام وإبطال العائلة.

> **ملاحظة الأسرار:** لا يحتوي المستودع أي كلمات مرور أو سلاسل اتصال حقيقية. تُنشأ حسابات الدخول أو تُضبط كلمات المرور خارج المستودع عبر مدير الأسرار أو متغيرات البيئة في بيئة التشغيل.

---

## 2. نموذج الأدوار وفصل الصلاحيات

| الدور | الغرض | القيود والصلاحيات |
| :--- | :--- | :--- |
| **`nabdbot_owner`** | مالك الجداول ومنفذ الهجرات | يملك الجداول، `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. لا يتجاوز RLS بسبب `FORCE ROW LEVEL SECURITY`. |
| **`nabdbot_app`** | دور تطبيق الخادم (FastAPI) | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. وصول مقيد بـ RLS للجداول المملوكة للمستخدم وجداول المصادقة/الجلسات (`identities`, `sessions` CRUD؛ `oidc_auth_challenges`, `refresh_tokens` `SELECT`/`INSERT`/`UPDATE` فقط بلا `DELETE`؛ `usage_quotas` `SELECT`/`INSERT`/`UPDATE` فقط بلا `DELETE`؛ وتنفيذ دوال المصادقة والموافقات والحصص `SECURITY INVOKER`)، و`SELECT` فقط على `tools` و`model_providers` و`model_gateway_config`، و`INSERT`/`SELECT` على `audit_log` (ممنوع `UPDATE`/`DELETE`/`TRUNCATE`). |
| **`nabdbot_worker`** | دور العامل غير المتزامن | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. نفس حدود العزل الإلزامية قبل معالجة بيانات أي مستخدم، مع حصر صلاحيته على `SELECT` فقط على `users` و`tools` و`model_providers` و`model_gateway_config` (بلا `INSERT`/`UPDATE`/`DELETE`)، وبلا أي صلاحية على جداول المصادقة/الجلسات أو `usage_quotas` أو دوال `PR-2`/`PR-3`. |
| **`nabdbot_audit`** | دور التدقيق والمراجعة | `INSERT` و`SELECT` على `audit_log` فقط؛ ممنوع عليه `UPDATE`/`DELETE`/`TRUNCATE`، وبلا أي صلاحية على جداول المستخدمين أو المصادقة/الجلسات أو `tools` أو جداول/دوال `Model Gateway`. |
| **`nabdbot_admin`** | الدور الإداري للأدوات والنماذج | `SELECT`/`INSERT`/`UPDATE`/`DELETE` على `tools` و`model_providers` و`SELECT`/`UPDATE` على `model_gateway_config` فقط (مع بقاء قيد `allow_paid_fallback = false` ملزماً للجميع)؛ بلا أي صلاحية على جداول المستخدمين أو المصادقة/الجلسات أو `usage_quotas` أو `audit_log`. |

> **الأسماء المرجعية المعتمدة للأدوار (`Canonical Role Naming`):** تعد أسماء `nabdbot_owner` و`nabdbot_app` و`nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin` هي الأسماء الرسمية المعتمدة في قاعدة البيانات والهجرات والاختبارات (مقابل الأسماء التصورية السابقة في وثائق التصميم مثل `db_owner` و`app_user` و`admin_role` و`audit_reader`/`audit_admin`).

---

## 3. قاعدة `SET LOCAL` داخل معاملة قصيرة

* يفتح التطبيق والعامل معاملة قصيرة (`BEGIN ... COMMIT/ROLLBACK`) ويضبطان في بدايتها:
  ```sql
  SET LOCAL app.current_user_id = '<authenticated-user-uuid>';
  ```
* **ممنوع** استخدام `SET app.current_user_id` على مستوى الجلسة؛ لأن تجمع الاتصالات (`Connection Pool` / `PgBouncer`) يعيد استخدام الاتصال نفسه لطلبات لاحقة، ما يسبب تسرب سياق بين مستخدمين.
* `SET LOCAL` ينتهي أثره تلقائياً عند `COMMIT` أو `ROLLBACK`.
* **الفشل المغلق (`Fail-Closed`):** تعتمد سياسات RLS على `NULLIF(current_setting('app.current_user_id', true), '')::uuid` (و`app.oidc_state_hash` لتحديات OIDC قبل الهوية، إضافةً إلى سياسات `SELECT`-فقط ضيقة عبر `app.oidc_provider`/`app.oidc_provider_subject` و`app.refresh_token_hash` لحل `user_id` قبل تثبيت `app.current_user_id`). عند غياب الهوية أو فراغها ترجع الاستعلامات **صفر صفوف** وتُرفض عمليات الكتابة صراحةً؛ وعند تمرير نص غير UUID يفشل التحويل فوراً.

---

## 4. قاعدة «العميل لا يحدد `user_id`»

* لا يقبل أي مسار API أو معالج مهام حقل `user_id` من جسم الطلب أو معلمات الاستعلام أو الترويسات المرسلة من العميل.
* يُستخرج `user_id` حصراً من الجلسة الموثقة على الخادم (أو من سجل المهمة الموثق في العامل) قبل ضبط `SET LOCAL app.current_user_id`.

---

## 5. تشغيل اختبارات العزل محلياً

تعتمد اختبارات [`../tests/db/test_rls_isolation.py`](../tests/db/test_rls_isolation.py) و[`../tests/db/test_auth_sessions.py`](../tests/db/test_auth_sessions.py) و[`../tests/db/test_approvals_gateway.py`](../tests/db/test_approvals_gateway.py) على `pytest` و`psycopg` ومتغيرات البيئة الآتية:

* `NABDBOT_TEST_OWNER_DSN`
* `NABDBOT_TEST_APP_DSN`
* `NABDBOT_TEST_WORKER_DSN`
* `NABDBOT_TEST_AUDIT_DSN`
* `NABDBOT_TEST_ADMIN_DSN`
* `NABDBOT_TEST_SUPERUSER_DSN` (اختياري لاختبارات تبديل الدور المباشر وتنظيف السجلات في بيئة الاختبار المحلية)

لتشغيل دورة اختبار معزولة عبر Docker بكلمات مرور عشوائية للجلسة:

```bash
./backend/tests/db/run_local.sh
```

عند ضبط `NABDBOT_STRICT_DB_TESTS=1` (كما في CI)، يفشل التشغيل صراحةً (`exit 1` / `pytest.fail`) بدلاً من التخطي إذا كان `docker` أو `pytest` أو `psycopg` أو أي من متغيرات `NABDBOT_TEST_*_DSN` المطلوبة مفقوداً.

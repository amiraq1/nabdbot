# أمان قاعدة البيانات والهجرات (`PR-1` — `SEC-01`)

تُطبّق هذه الهجرات عزل البيانات الصلب (`FORCE ROW LEVEL SECURITY`) وفصل الأدوار في PostgreSQL وفق [`docs/PRD-v1.3.md`](../../docs/PRD-v1.3.md) (الأقسام `6.1`، `6.5`، `8`، و`TC-SEC-36` بما يشمل المعرّفات الفرعية `TC-SEC-36a` و`TC-SEC-36b`؛ بينما تخص `TC-SEC-37` و`TC-SEC-38` في الـ PRD الموافقات الذرية و`Egress` على الترتيب).

---

## 1. ترتيب تطبيق الهجرات (`Migration Order`)

يجب تطبيق ملفات SQL بالترتيب الصارم الآتي (باستخدام `ON_ERROR_STOP=1`):

1. [`migrations/0001_roles.sql`](migrations/0001_roles.sql) — يُنفّذ بصلاحية تهيئة القاعدة (مثل مسؤول النشر) لإنشاء الأدوار الخمسة بدون صلاحيات `SUPERUSER` أو `BYPASSRLS` أو `CREATEDB` أو `CREATEROLE`، وبلا كلمات مرور داخل الملف.
2. [`migrations/0002_core_tables.sql`](migrations/0002_core_tables.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لإنشاء الجداول الأساسية (`users`, `conversations`, `messages`, `agent_runs`, `approvals`, `memories`, `tools`, `audit_log`) وقيودها وفهارسها.
3. [`migrations/0003_rls.sql`](migrations/0003_rls.sql) — يُنفّذ ضمن معاملة تضبط `SET LOCAL ROLE nabdbot_owner` لتفعيل `ENABLE` و`FORCE ROW LEVEL SECURITY` على الجداول الحساسة وتطبيق الصلاحيات الدقيقة لكل دور.

> **ملاحظة الأسرار:** لا يحتوي المستودع أي كلمات مرور أو سلاسل اتصال حقيقية. تُنشأ حسابات الدخول أو تُضبط كلمات المرور خارج المستودع عبر مدير الأسرار أو متغيرات البيئة في بيئة التشغيل.

---

## 2. نموذج الأدوار وفصل الصلاحيات

| الدور | الغرض | القيود والصلاحيات |
| :--- | :--- | :--- |
| **`nabdbot_owner`** | مالك الجداول ومنفذ الهجرات | يملك الجداول، `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. لا يتجاوز RLS بسبب `FORCE ROW LEVEL SECURITY`. |
| **`nabdbot_app`** | دور تطبيق الخادم (FastAPI) | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. وصول مقيد بـ RLS للجداول المملوكة للمستخدم، `SELECT` فقط على `tools`، و`INSERT`/`SELECT` على `audit_log` (ممنوع `UPDATE`/`DELETE`/`TRUNCATE`). |
| **`nabdbot_worker`** | دور العامل غير المتزامن | `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`. نفس حدود العزل الإلزامية قبل معالجة بيانات أي مستخدم، مع حصر صلاحيته على `SELECT` فقط على جدول `users` (بلا `INSERT`/`UPDATE`/`DELETE`). |
| **`nabdbot_audit`** | دور التدقيق والمراجعة | `INSERT` و`SELECT` على `audit_log` فقط؛ ممنوع عليه `UPDATE`/`DELETE`/`TRUNCATE`، وبلا أي صلاحية على جداول المستخدمين أو `tools`. |
| **`nabdbot_admin`** | الدور الإداري للأدوات | `SELECT`/`INSERT`/`UPDATE`/`DELETE` على `tools` فقط؛ بلا أي صلاحية على جداول المستخدمين أو `audit_log`. |

> **الأسماء المرجعية المعتمدة للأدوار (`Canonical Role Naming`):** تعد أسماء `nabdbot_owner` و`nabdbot_app` و`nabdbot_worker` و`nabdbot_audit` و`nabdbot_admin` هي الأسماء الرسمية المعتمدة في قاعدة البيانات والهجرات والاختبارات (مقابل الأسماء التصورية السابقة في وثائق التصميم مثل `db_owner` و`app_user` و`admin_role` و`audit_reader`/`audit_admin`).

---

## 3. قاعدة `SET LOCAL` داخل معاملة قصيرة

* يفتح التطبيق والعامل معاملة قصيرة (`BEGIN ... COMMIT/ROLLBACK`) ويضبطان في بدايتها:
  ```sql
  SET LOCAL app.current_user_id = '<authenticated-user-uuid>';
  ```
* **ممنوع** استخدام `SET app.current_user_id` على مستوى الجلسة؛ لأن تجمع الاتصالات (`Connection Pool` / `PgBouncer`) يعيد استخدام الاتصال نفسه لطلبات لاحقة، ما يسبب تسرب سياق بين مستخدمين.
* `SET LOCAL` ينتهي أثره تلقائياً عند `COMMIT` أو `ROLLBACK`.
* **الفشل المغلق (`Fail-Closed`):** تعتمد سياسات RLS على `NULLIF(current_setting('app.current_user_id', true), '')::uuid`. عند غياب الهوية أو فراغها ترجع الاستعلامات **صفر صفوف** وتُرفض عمليات الكتابة صراحةً؛ وعند تمرير نص غير UUID يفشل التحويل فوراً.

---

## 4. قاعدة «العميل لا يحدد `user_id`»

* لا يقبل أي مسار API أو معالج مهام حقل `user_id` من جسم الطلب أو معلمات الاستعلام أو الترويسات المرسلة من العميل.
* يُستخرج `user_id` حصراً من الجلسة الموثقة على الخادم (أو من سجل المهمة الموثق في العامل) قبل ضبط `SET LOCAL app.current_user_id`.

---

## 5. تشغيل اختبارات العزل محلياً

تعتمد اختبارات [`../tests/db/test_rls_isolation.py`](../tests/db/test_rls_isolation.py) على `pytest` و`psycopg` ومتغيرات البيئة الآتية:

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

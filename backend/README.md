# `backend/` — الخادم الخلفي (`Python FastAPI Modular Monolith`)

**الحالة:** المرحلة 1 — الشريحة الأولى (`FastAPI Slice 1` التطويرية): تطبيق `FastAPI` قيد العمل (`app/main.py`, `app/core/`, `app/modules/{policy,gateway,store}`) بمخزن ذاكري تطويري صريح (`InMemoryStore`) ومصادقة تطويرية، إلى جانب هجرات قاعدة البيانات وأدوار العزل (`backend/db/migrations/`؛ `PR-1`..`PR-3` و`PR-5`) ووحدة حماية الخروج من SSRF (`app/egress/`؛ `PR-4` / `SEC-03`).  
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6`, `7`, `8`, `9`, `11`) و[`config/timings.json`](../config/timings.json)

---

## 1. المسؤوليات (`Responsibilities`)
- استقبال طلبات `/v1/*` خلف البوابة العكسية (`Caddy/Nginx`)، وتمرير `request_id`/`trace_id` عبر جميع الطبقات مع تنقيح آلي للأسرار والرموز في السجلات (`NFR-11`).
- التحقق الصارم عند الإقلاع (`Fail-fast`) من متغيرات البيئة الحرجة، ومنع `DEBUG=true` في الإنتاج، وفحص [`config/timings.json`](../config/timings.json) مقابل نطاقات [`config/timings.schema.json`](../config/timings.schema.json) (`TC-SEC-35`).
- تنفيذ المصادقة الخادمية الكاملة لـ Google OIDC + PKCE (`start` / `exchange` / `refresh` / `logout`) عبر تحقق JWKS و`iss`/`aud`/`exp`/`nonce` وتدوير `refresh_token` الذري بـ `SELECT FOR UPDATE` (`SEC-04`, `SEC-07`).
- فرض عزل البيانات عبر PostgreSQL بدور **`app_user`** في معاملات قصيرة تضبط `SET LOCAL app.current_user_id` مع رفض قاطع عند غياب الهوية (`SEC-01`).
- فرض جدول الأدوات وأوضاع المهمة (`discussion` / `execute`) عبر **`Policy Engine`** على مستوى الخادم قبل ملامسة أي أداة أو شبكة (`Section 1.3`).
- إدارة دورة حياة المحادثات، وتشغيلات الوكيل، وإصدار تذاكر `X-SSE-Ticket` الأحادية (`30s`) وسقف التزامن (`3` اتصالات/مستخدم) وملكية `Last-Event-ID` (`SEC-06`).
- امتلاك **`Model Gateway`** للحصص الذرية (`usage_quotas`) وسياسة المجاني أولاً (`allow_paid_fallback = false`)، ودمج أي AI Gateway خارجي كـ `Adapter` فقط.
- إدارة سجل التدقيق ثنائي الطور (`intent`/`outcome`) بمبدأ `Fail-Closed`، وتقديم بيان `Security Floor` مع فرض `min_version_code` على `X-App-Version-Code` (`426`)، وتنفيذ `DELETE /v1/account` مع استثناءات الاحتفاظ و`deleted_accounts_tombstone`.

## 2. الحدود المعمارية: المنفّذ مقابل المخطط (`Implemented vs Planned Boundaries`)

### المنفّذ حالياً (`Implemented`)
- **`FastAPI Slice 1` التطويري (`app/main.py`, `app/core/`, `app/modules/`):**
  - [`app/main.py`](app/main.py): مصنع التطبيق `create_app()` مع فحص صارم عند الإقلاع (`Fail-Closed`) لعقد [`config/timings.json`](../config/timings.json)، وتوليد `X-Request-ID`، وتقييد حجم جسم الطلب (`max_json_body_bytes`)، ونقاط النهاية: `GET /healthz`، و`POST/GET/DELETE /v1/conversations`، و`GET/POST /v1/conversations/{id}/messages`، و`POST /v1/runs/{id}/stream-ticket`، و`GET /v1/runs/{id}`، و`GET /v1/runs/{id}/events` (SSE بنبض وتذكرة `X-SSE-Ticket` أحادية الاستخدام عبر الترويسة حصراً)، و`GET /v1/approvals?status=pending` (قائمة فارغة في MVP).
  - [`app/core/`](app/core/): تحميل الإعدادات من البيئة (`config.py`: `NOMASK_API_KEY` اختياري، `solar-mini-4-5`، `https://api.nomask.ai/v1`)، ومحقق التوقيتات والترابطات العابرة للحقول (`timings.py`: تطابق `retry_delays_seconds` مع `max_retries`، و`sse.max_stream_duration_seconds >= agent_run.execution_timeout_seconds`، و`allow_paid_fallback == false`)، ومصادقة التطوير (`auth.py`: `NABDBOT_DEV_TOKEN` أو وضع `NABDBOT_ALLOW_LOCALHOST_DEV` الصريح للمحلي فقط — **ليست مصادقة إنتاجية**؛ ستُستبدل بـ OIDC + PKCE).
  - [`app/modules/policy/`](app/modules/policy/engine.py): محرك السياسة (`discussion` يسمح بـ `model` و`web_read` فقط؛ `execute` يسمح بالأدوات المسجلة الداخلية مع تعطيل أدوات الأثر الخارجي في MVP؛ رفض فوري لأي وضع أو أداة مجهولة).
  - [`app/modules/gateway/`](app/modules/gateway/client.py): بوابة النماذج المتوافقة مع OpenAI عبر `httpx` (المزود الأساسي `NoMask`، مهلة من `timings.json`، إعادة محاولة بحد أقصى `2` لأخطاء الشبكة/`5xx` فقط، بلا انتقال صامت للمدفوع، ومع `dev-echo` حتمي بوسم `provider=dev-echo` عند غياب `NOMASK_API_KEY`).
  - [`app/modules/store/`](app/modules/store/memory_store.py): مخزن ذاكري تطويري صريح (`InMemoryStore`) للمحادثات والرسائل والتشغيلات والأحداث وتذاكر `X-SSE-Ticket` (`30s` TTL، استهلاك أحادي ذري، تذكرة جديدة لكل إعادة اتصال).
- `app/egress/` — سياسة حماية الخروج ومكافحة SSRF (`PR-4` / `SEC-03`) بالمكتبة القياسية فقط (`Pure Python stdlib`):
  - [`app/egress/policy.py`](app/egress/policy.py) و[`app/egress/__init__.py`](app/egress/__init__.py): التحقق الصارم من الروابط (`http/https`، منفذا `80/443`، رفض بيانات الاعتماد، رفض `localhost` ونهايات Metadata السحابية `169.254.169.254` و`fd00:ec2::254` و`metadata.google.internal`، معالجة `IDN/punycode` الصريحة وكشف التمويه، حظر IPv4-mapped/compatible IPv6 وتمثيلات IP العشرية/الثمانية/الست عشرية)، فحص كل عناوين `A/AAAA` القابلة للحقن مع توثيق تثبيت السوكيت (`Socket Pinning`) ضد `DNS Rebinding`، فحص سلسلة التوجيهات (حد `3` قفزات ومنع خفض `https -> http`)، وفحص حدود الاستجابة (`15s`، `2MB` بعد فك الضغط، نسبة `10:1`، وأنواع MIME المسموحة `text/html`, `text/plain`, `application/json`, `application/xhtml+xml`) بدون أي جلب شبكي فعلي.
- [`backend/db/migrations/`](db/migrations/) — هجرات PostgreSQL الفعلية (`0001_roles.sql` .. `0008_outbox_hardening.sql`) التي تديرها هوية `nabdbot_owner` (`db_owner` تصوراً) منفصلة عن وقت تشغيل `nabdbot_app` (`app_user`)، مع [`db/queries/auth_rotation.sql`](db/queries/auth_rotation.sql) ودليل [`db/README.md`](db/README.md).
- [`tests/`](tests/) — اختبارات وحدة حماية الخروج القياسية ([`tests/test_egress_policy.py`](tests/test_egress_policy.py))، واختبارات FastAPI Slice 1 ([`tests/test_api.py`](tests/test_api.py))، واختبارات عزل PostgreSQL و`FORCE RLS` ([`tests/db/`](tests/db/)).

### المخطط للمراحل القادمة (`Next: DB / OIDC / Worker`)
- **ربط قاعدة البيانات (`DB`):** استبدال `InMemoryStore` بربط PostgreSQL بدور `nabdbot_app` (`app_user`) داخل معاملات قصيرة تضبط `SET LOCAL app.current_user_id` لتطبيق `FORCE RLS` فعلياً على المحادثات والرسائل والتشغيلات والأحداث والحصص الذرية وسجل التدقيق.
- **المصادقة الإنتاجية (`OIDC`):** استبدال `NABDBOT_DEV_TOKEN` بمسار `Google OIDC + PKCE` (`POST /v1/auth/oidc/start`, `exchange`, `refresh`, `logout`) والتحقق من `JWKS`/`iss`/`aud`/`exp`/`nonce` وتدوير `refresh_token` الذري.
- **المشغّل غير المتزامن والموافقات (`Worker`):** تفريغ تنفيذ التشغيلات طويلة الأمد (سقف `600s`) إلى `worker/` عبر `outbox_events`، وتفعيل الموافقات الذرية المرتبطة بـ `action_hash` و`idempotency_key` وTTL `300s`، وإلغاء التشغيل والذاكرة و`Security Floor`.

## 2.1 الاختبارات المحلية وبوابات التحقق
- **اختبارات وحدة حماية الخروج (`PR-4` / `Pure Stdlib`, بدون `pip`):**
  ```bash
  PYTHONPATH=backend python3 -B -m unittest discover -s backend/tests -p "test_egress*.py" -t backend/tests -v
  ```
- **اختبارات FastAPI Slice 1 (مع `backend/requirements.txt`):**
  ```bash
  pip install -r backend/requirements.txt pytest
  PYTHONPATH=backend python3 -B -m pytest -v backend/tests/test_api.py
  ```
- **اختبارات عزل قاعدة البيانات والهجرات (`PR-1`..`PR-3`):** انظر [`db/README.md`](db/README.md) و[`tests/db/run_local.sh`](tests/db/run_local.sh).

## 3. الممنوعات الصارمة (`Prohibitions`)
- **ممنوع قطعياً** اتصال وقت تشغيل `api` بقاعدة البيانات بصلاحيات `db_owner` أو `SUPERUSER` أو `BYPASSRLS` أو `admin_role` (`SEC-01`).
- **ممنوع** قبول `user_id` من جسم الطلب أو استعلامه؛ يُستخرج `user_id` حصراً من الجلسة الموثقة (`SEC-01`).
- **ممنوع** تعديل جدول `tools` أو `security_floor_state` أو تنفيذ `UPDATE/DELETE/TRUNCATE` على `audit_log` من دور `app_user` (`SEC-01`, `SEC-05`).
- **ممنوع** استدعاء أي مزود ذكاء اصطناعي أو AI Gateway خارجي من أي وحدة خارج `app/modules/gateway/`، وممنوع أي تحويل صامت لفئة مدفوعة (`PRD Section 7`, `NFR-13`).
- **ممنوع** اتصال حاوية/خدمة `api` مباشرة بالإنترنت العام خارج `Egress Proxy` ونهايات مزودي النماذج المعتمدة في `gateway` (`SEC-03`).
- **ممنوع** استبدال PostgreSQL بـ SQLite في الاختبارات أو اعتماد أي كود يوقف أو يتجاوز `FORCE RLS` (`PRD Section 11.2`).
- **ممنوع** طباعة التوكنات أو تذاكر `X-SSE-Ticket` أو محتوى الجلسات الحساس في السجلات أو الاستجابات الخاطئة.

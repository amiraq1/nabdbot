# `backend/` — الخادم الخلفي (`Python FastAPI Modular Monolith`)

**الحالة:** المرحلة 0 — وثيقة حدود ومسؤوليات فقط (لا يوجد كود تطبيق بعد).  
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6`, `7`, `8`, `9`)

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

## 2. الحدود المعمارية المخططة (`Module Boundaries`)
- `app/main.py` — التهيئة، Middleware، فحص `timings.json` عند الإقلاع.
- `app/core/` — الإعدادات الصارمة، تجمع الاتصالات، معاملات `SET LOCAL`، وحدود API (`SEC-14`).
- `app/modules/{auth,chat,agent,policy,approvals,memory,gateway,audit,account,security_floor}/` — وحدات نطاقية معزولة تتواصل عبر واجهات خدمة داخلية فقط.
- `app/migrations/` — هجرات Alembic التي تديرها هوية `db_owner` (منفصلة عن وقت تشغيل `app_user`).

## 3. الممنوعات الصارمة (`Prohibitions`)
- **ممنوع قطعياً** اتصال وقت تشغيل `api` بقاعدة البيانات بصلاحيات `db_owner` أو `SUPERUSER` أو `BYPASSRLS` أو `admin_role` (`SEC-01`).
- **ممنوع** قبول `user_id` من جسم الطلب أو استعلامه؛ يُستخرج `user_id` حصراً من الجلسة الموثقة (`SEC-01`).
- **ممنوع** تعديل جدول `tools` أو `security_floor_state` أو تنفيذ `UPDATE/DELETE/TRUNCATE` على `audit_log` من دور `app_user` (`SEC-01`, `SEC-05`).
- **ممنوع** استدعاء أي مزود ذكاء اصطناعي أو AI Gateway خارجي من أي وحدة خارج `app/modules/gateway/`، وممنوع أي تحويل صامت لفئة مدفوعة (`PRD Section 7`, `NFR-13`).
- **ممنوع** اتصال حاوية/خدمة `api` مباشرة بالإنترنت العام خارج `Egress Proxy` ونهايات مزودي النماذج المعتمدة في `gateway` (`SEC-03`).
- **ممنوع** استبدال PostgreSQL بـ SQLite في الاختبارات أو اعتماد أي كود يوقف أو يتجاوز `FORCE RLS` (`PRD Section 11.2`).
- **ممنوع** طباعة التوكنات أو تذاكر `X-SSE-Ticket` أو محتوى الجلسات الحساس في السجلات أو الاستجابات الخاطئة.

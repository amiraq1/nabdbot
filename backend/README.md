# `backend/` — الخادم الخلفي (`Python FastAPI Modular Monolith`)

**الحالة:** أُضيف أساس تشغيل إنتاجي لخادم FastAPI. الوضع الافتراضي هو `NABDBOT_ENV=production` ويبدأ الخادم بفشل مغلق ما لم تتوفر إعدادات PostgreSQL و`GOOGLE_WEB_CLIENT_ID` وJWT واعتماد المزوّد المحدد، ويثبت اتصال قاعدة البيانات أنه يستطيع استخدام الدور غير المميز `nabdbot_app`. أوضاع `development` و`test` اختيارية صراحةً وتستخدم `InMemoryStore`؛ لا يوجد رجوع تلقائي إلى مخزن الذاكرة في الإنتاج.

**المراجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) و[`config/timings.json`](../config/timings.json).

---

## 1. المنفّذ حالياً (`Implemented`)

- **المصادقة والإعدادات:** `NABDBOT_ENV` بقيم `production` / `development` / `test`، والتحقق من إعدادات الإنتاج عند بدء التطبيق، ورفض رمز التطوير وتجاوز localhost في الإنتاج. يبدأ مسار Google Credential Manager بتحدي أحادي الاستخدام `state`/`nonce`، ثم يتحقق الخادم مباشرة من Google ID Token عبر JWKS (`RS256`، جمهور مطابق تماماً لـ`GOOGLE_WEB_CLIENT_ID`، `iss`، `exp`/`iat`، `sub`، بريد موثّق ومطابقة nonce). لا يحتاج المسار إلى client secret أو redirect URI. رموز الوصول JWT قصيرة الأجل؛ تدوير رموز التحديث ذري مع كشف إعادة الاستخدام وإبطال العائلة، والخروج يدعم الجلسة الحالية أو جميع جلسات الحساب.
- **PostgreSQL وRLS:** [`app/modules/store/postgres_store.py`](app/modules/store/postgres_store.py) ينفّذ كل عملية في معاملة قصيرة بدور `nabdbot_app` مع ضبط `app.current_user_id` محلياً قبل استعلامات المستأجر. يشمل المخزن المحادثات والرسائل والتشغيلات والأحداث والجلسات وتحديات OIDC وتذاكر SSE والحصص. أُضيفت الهجرة [`0015_oidc_token_challenges.sql`](db/migrations/0015_oidc_token_challenges.sql) للسماح بتحدي Credential Manager بلا PKCE أو redirect؛ وتبقى قيم hash فقط لـ`state`/`nonce` وآلية الاستهلاك الذري. هجرة `0012` تبقى حافظة tombstone مجزأ لهويات الحسابات المحذوفة.
- **تشغيلات النموذج والبث:** الحصص تستدعي دوال الحجز والتسوية الذرية في PostgreSQL، مع تعطيل الانتقال المدفوع. تذاكر SSE أحادية الاستخدام ومخزنة كـ hash ومرتبطة بجلسة؛ يُتحقق من `Last-Event-ID` قبل استهلاك التذكرة. إلغاء التشغيل وإغلاق التطبيق يلغيان مهام البث وينقلان التشغيل إلى حالة نهائية. يفرض `ModelGateway` مهلة كلية للبث وحداً تراكمياً للبايتات، بالإضافة إلى مهلة القراءة.
- **Cloudflare Workers AI (اختيار صريح):** يتطلب `NABDBOT_MODEL_PROVIDER=cloudflare` مع `CLOUDFLARE_ACCOUNT_ID` و`CLOUDFLARE_API_TOKEN` و`CLOUDFLARE_MODEL_ID` بلا قيم افتراضية؛ قيمة النموذج هي معرّف Cloudflare الكامل مثل `@cf/openai/gpt-oss-120b`. يستخدم adapter مسار OpenAI-compatible للحساب على `api.cloudflare.com`، ويفرض `trust_env=False` ووكيل `NABDBOT_EGRESS_PROXY_URL` دون رجوع مباشر، وحد `model_gateway.total_deadline_seconds` و`model_gateway.max_output_bytes` على الردود المتدفقة وغير المتدفقة. يبقى `allow_paid_fallback=false` إلزامياً. خزّن token في مدير الأسرار أو ملف mounted عبر `CLOUDFLARE_API_TOKEN_FILE`؛ لا يطبع الإعداد token في `repr` ولا تتضمن أخطاء البوابة محتوى استجابة المزود. حجز الحصة يستخدم slug النموذج المسجل في قاعدة البيانات؛ سجل Cloudflare الحالي معطل افتراضياً، فلا يفعّل هذا التغيير المزود تلقائياً ولا يغيّر ADR-007/008 أو حالة Release.
- **FastAPI وPolicy Engine:** مسارات الصحة والمحادثات والرسائل والتشغيلات وتذاكر/أحداث SSE والإلغاء والموافقات للقراءة، مع فحص سياسات الوضع والأدوات قبل استدعاء البوابة. يضيف middleware معرّف الطلب وحد حجم جسم JSON.
- **أوضاع التطوير والاختبار:** `InMemoryStore` و`dev-echo` للاستخدام الصريح في `development` أو `test` فقط. اختبارات OIDC/JWT تستخدم مفاتيح RSA وEC محلية؛ لا تتطلب اتصالاً فعلياً بـ Google.
- **حماية Egress:** `app/egress/` يوفر `SafeEgressClient` الذي يمر حصراً عبر بروكسي CONNECT مخصص في `infra/`، مع إعادة التحقق من التحويلات وحدود المهلة والاستجابة وفك الضغط. البروكسي يثبت DNS إلى عنوان رقمي متحقق ويمرر TLS دون إنهائه؛ إثبات عزل الشبكة وسلوك DNS المضمّن في Docker ما يزالان غير متحققين حتى نجاح فحوص Compose وقت التشغيل.

### Google sign-in client configuration

Configure exactly two Google Cloud OAuth clients for sign-in only (`openid email profile`): one Web application client and one Android client. Set the Web client's public ID as `GOOGLE_WEB_CLIENT_ID`; the same ID is the exact `aud` accepted by the backend and the Android `GetGoogleIdOption.serverClientId`. The Android client must be bound to `com.amnabd.nabdbot` and the signing certificate's SHA-1 fingerprint. The Credential Manager ID-token flow has no `client_secret` or `redirect_uri` requirement.

### Cloudflare Workers AI configuration

The selected provider is controlled by `NABDBOT_MODEL_PROVIDER`; leave it unset for the legacy NoMask/dev-echo behavior. For Cloudflare, set all of `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_API_TOKEN`, and `CLOUDFLARE_MODEL_ID`. The token can be supplied with `CLOUDFLARE_API_TOKEN_FILE` and must remain in the deployment secret manager or a mounted secret. No credential is checked into this repository. The adapter calls Cloudflare's account-scoped OpenAI-compatible endpoint at `https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1/chat/completions` and permits only the backend proxy route to `api.cloudflare.com:443`.

Cloudflare selection does not close ADR-008 or enable its database registry row. The production quota registry must explicitly contain and enable the configured model before requests can proceed; disabled or missing entries remain fail-closed. Official references: [Workers AI REST API](https://developers.cloudflare.com/workers-ai/get-started/rest-api/) and [OpenAI compatibility](https://developers.cloudflare.com/workers-ai/configuration/open-ai-compatibility/).

## 2. ما يزال مخططاً (`Pending`)

- **Worker:** يوفّر `worker/` الآن أساس التنفيذ المستمر و`outbox` ومعالج `web_fetch`؛ ما يزال التنسيق الكامل بحد التنفيذ الفعلي `600` ثانية وPlaywright Sandbox والمهام الدورية للتطهير وسياسات `untrusted_data` عملاً لاحقاً.
- **دليل عزل Egress وقت التشغيل:** يلزم نجاح فحوص Compose التي تثبت فشل المسار المباشر ونجاح/رفض الاتصالات عبر البروكسي وسلوك DNS في الشبكات الداخلية قبل اعتبار حدّ الخروج مثبتاً.
- **واجهات المنتج الأخرى:** تنفيذ API كامل للموافقات، وحذف الحساب والتدقيق التشغيلي لم يكتمل ضمن أساس الخادم هذا؛ وجود جداول/هجرات لهذه الميزات لا يعني أن واجهاتها أو تدفقاتها قد تم توصيلها.

## 3. الاختبارات والتحقق

- اختبارات FastAPI وOIDC والبوابة:
  ```bash
  PYTHONPATH=backend python3 -m pytest -q \
    backend/tests/test_api.py \
    backend/tests/test_production_config.py \
    backend/tests/test_oidc_gateway_foundation.py
  ```
- اختبارات PostgreSQL 16 تشمل الهجرات وRLS والجلسات والموافقات والتدقيق وواجهات الإنتاج فوق PostgreSQL:
  ```bash
  NABDBOT_STRICT_DB_TESTS=1 PYTHONPATH=backend python3 -m pytest -q backend/tests/db
  ```
  يلزم ضبط `NABDBOT_TEST_*_DSN` للأدوار المنفصلة؛ استخدم [`tests/db/run_local.sh`](tests/db/run_local.sh) لإعداد حاوية محلية عند توفر Docker.
- فحص عقد التوقيتات:
  ```bash
  python3 - <<'PY'
  import json
  from pathlib import Path
  from jsonschema import Draft202012Validator
  schema = json.loads(Path("config/timings.schema.json").read_text())
  timings = json.loads(Path("config/timings.json").read_text())
  Draft202012Validator.check_schema(schema)
  Draft202012Validator(schema).validate(timings)
  assert timings["model_gateway"]["allow_paid_fallback"] is False
  assert timings["security_floor"]["manifest_ttl_seconds"] == 86400
  assert 1 <= timings["security_floor"]["manifest_ttl_seconds"] <= 86400
  print("timings schema and invariant checks passed")
  PY
  ```

## 4. ضوابط أمنية ثابتة

- ممنوع اتصال API بدور `nabdbot_owner` أو `SUPERUSER` أو `BYPASSRLS`؛ يلزم دور `nabdbot_app` مع `FORCE ROW LEVEL SECURITY`.
- لا يُقبل `user_id` من جسم الطلب أو معاملاته؛ تُستمد هوية المستخدم من JWT، ويُضبط سياق RLS داخل المعاملة نفسها.
- لا تُطبع رموز الوصول/التحديث أو تذاكر `X-SSE-Ticket` أو بيانات الاعتماد في السجلات أو الأخطاء.
- لا يُسمح بانتقال صامت إلى مزود مدفوع، ولا يُستبدل PostgreSQL بـ SQLite في اختبارات RLS.

### Security floor and client versions

Production requires `NABDBOT_SECURITY_FLOOR_PRIVATE_KEY` (32-byte Ed25519 seed encoded as unpadded base64url), `NABDBOT_SECURITY_FLOOR_KEY_ID` (never a test key ID), positive `NABDBOT_SECURITY_FLOOR_MIN_VERSION_CODE`, and a separate `NABDBOT_SECURITY_FLOOR_ADMIN_DATABASE_URL`. Keep the private key in a secret manager and never log it. The manifest TTL defaults to `86400` seconds in `config/timings.json`; `NABDBOT_SECURITY_FLOOR_TTL_SECONDS` overrides it and is bounded inclusively to `1..86400` seconds. Startup validates TLS on both DB URLs, verifies the API login can assume only `nabdbot_app`, and uses the separate non-privileged admin login to assume `nabdbot_admin` and atomically publish the signed singleton. Startup and each periodic renewal publish a new `valid_until` and increment `seq` exactly once; the exact `(seq, min_version_code, key_id, valid_until)` tuple, canonical payload bytes, and signature are stored together, so a sequence never changes its payload. Renewals follow the configured six-hour check interval. Startup fails closed if publication or the API-role read fails. `GET /v1/security-floor` remains reachable to old clients and returns the exact persisted signed envelope. Production `/v1/*` endpoints require the positive ASCII decimal `X-App-Version-Code` header except `GET /health`, `/healthz`, `/readyz`, `GET /v1/security-floor`, and `POST /v1/auth/logout`; internal and worker routes are also exempt. Malformed values return 400 and missing/older versions return 426. Migration `0013_security_floor_state.sql` stores durable state; API role has SELECT only and admin role has write access. Never configure the app-role URL with owner, superuser, or admin credentials.

### Trusted proxy rate-limit identity

`NABDBOT_TRUSTED_PROXY_CIDRS` is an optional comma-separated list of IPv4/IPv6 networks (for example, `10.0.0.0/24,2001:db8::/64`). It defaults to empty, so `X-Forwarded-For` is ignored unless the immediate peer belongs to a configured network. For trusted peers, the API selects the right-most untrusted address in the forwarded chain for unauthenticated rate-limit buckets; malformed forwarding values fall back to the peer address. Configure only the exact proxy networks that connect directly to the API.

### PostgreSQL pooling and run timeouts

`PostgresStore` uses a bounded `psycopg_pool` (default minimum 1 and maximum 10 connections). Production API and admin pools open during FastAPI startup and close on shutdown or startup failure. Every repository operation runs in a transaction with transaction-local role and tenant settings, so reused connections do not retain a prior tenant context. Async routes and SSE polling run synchronous store operations in worker threads; SSE polls every 0.5 seconds. `agent_run.execution_timeout_seconds` bounds streaming and non-streaming execution; timed-out work is marked `timed_out`, while other execution failures are finalized as `failed` and release their run slot.

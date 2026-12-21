# نموذج التهديدات وحدود الثقة (`Threat Model` — `Candidate v1.3`)

**المرجع:** [`PRD-v1.3.md`](PRD-v1.3.md) (الأقسام `1` و`3` و`6` و`7` و`8` و`11`)  
**المبدأ الحاكم:** أمن افتراضي (`Secure-by-Default`) وفشل مغلق (`Fail-Closed`) دون أي أسرار في العميل أو المستودع أو السجلات.

---

## 1. المكونات (`Components`)

| المكون | المسار | الدور الأمني والتشغيلي |
| :--- | :--- | :--- |
| **عميل أندرويد** | `android/` | واجهة Compose أصلية (RTL/LTR)، Google Credential Manager للحصول على ID Token مع nonce من الخادم، تخزين الجلسة في Keystore، بث SSE عبر `X-SSE-Ticket`، والتحقق من بيان `Ed25519 Security Floor`. |
| **البوابة العكسية** | `infra/proxy/` *(مخطط / Planned)* | Caddy/Nginx عند حافة الخادم: إنهاء TLS 1.2+/1.3، حدود المعدل، سقف جسم الطلب (`64KB`)، وتنقيح الترويسات والتذاكر من السجلات. |
| **الخادم الخلفي** | `backend/` | FastAPI Modular Monolith: المصادقة (`OIDC` + تدوير ذري)، المحادثات، تذاكر SSE وحدودها، `Policy Engine`، الموافقات، الذاكرة، `Model Gateway`، التدقيق، حذف الحساب، وفحص `Security Floor`. |
| **المعالج غير المتزامن** | `worker/` | استهلاك `Queue`/`Outbox`، تشغيل Orchestrator (سقف `600s`)، تنفيذ الأدوات، التحقق الذري `SELECT FOR UPDATE` للموافقات، وتشغيل `Playwright Sandbox` (P1). |
| **وكيل الخروج المعزول** | `infra/egress/` *(مخطط / Planned)* | المنفذ الوحيد للويب (`web_fetch` / `browser_read`): DNS معزول، حظر IP الخاصة/IPv4-mapped IPv6/IDN، فحص Redirects وTLS/SNI، وفحص MIME وحد `2MB` بعد فك الضغط. |
| **قاعدة البيانات** | `infra/postgres/` *(مخطط / Planned؛ الهجرات الأولية الحالية في `backend/db/migrations/`)* | PostgreSQL بأدوار منفصلة (`db_owner`, `app_user`, `admin_role`, `audit_reader`, `audit_admin`) مع `FORCE ROW LEVEL SECURITY` و`SET LOCAL app.current_user_id`. |
| **خدمات خارجية** | — | Google OIDC / JWKS، مزودو النماذج المجانية (عبر `Model Gateway` + `Adapter`)، شبكة الويب العامة (غير موثوقة)، ووجهة نسخ `audit_log` المستقلة (Append/WORM). |

---

## 2. حدود الثقة (`Trust Boundaries`)

```mermaid
flowchart LR
  Client["عميل أندرويد (غير موثوق: قد يُعاد تثبيته أو يُعدَّل)"]
  Proxy["TB-1: Caddy/Nginx (TLS + Rate Limit + 64KB + Log Redaction)"]
  API["FastAPI Modular Monolith (Policy + Gateway + Auth)"]
  DB["TB-2: PostgreSQL (FORCE RLS + app_user != db_owner)"]
  Worker["TB-3: Worker (FOR UPDATE + idempotency_key + audit intent/outcome)"]
  Egress["TB-4: Egress Proxy (Isolated DNS + Socket Pinning + 2MB/MIME)"]
  Web["TB-5: الويب والموصلات الخارجية (untrusted_data)"]
  LLM["TB-6: مزودو LLM المجانيون (عبر Model Gateway Adapter فقط)"]
  WORM["TB-7: وجهة نسخ Audit المستقلة (Append/WORM)"]

  Client -->|"HTTPS + Bearer + X-App-Version-Code + X-SSE-Ticket"| Proxy
  Proxy --> API
  API -->|"SET LOCAL app.current_user_id"| DB
  API -->|"Outbox / Queue"| Worker
  Worker -->|"SET LOCAL app.current_user_id"| DB
  Worker -->|"web_fetch (HTTP/HTTPS 80/443)"| Egress
  Egress --> Web
  API -->|"Model Gateway Only"| LLM
  Worker -->|"Model Gateway Only"| LLM
  DB -->|"Periodic Signed Export"| WORM
```

### وصف حدود الثقة السبعة
- **`TB-1` (الجهاز غير الموثوق ↔ حافة الخادم):** يُفترض أن الجهاز قد يتعرض لمسح البيانات، أو التلاعب بالترويسات (`X-App-Version-Code`, `device_id`, `user_id`)، أو محاولات إعادة إرسال الطلبات. لا يقبل الخادم `user_id` من العميل، ولا يعد `device_id` دليل هوية، ويفرض `min_version_code` خادمياً (`426`).
- **`TB-2` (التطبيق/العامل ↔ PostgreSQL):** يعمل `api` و`worker` بدور `app_user` فقط (بلا `SUPERUSER` أو `BYPASSRLS` أو ملكية جداول) مع `FORCE ROW LEVEL SECURITY` ومعاملات قصيرة تبدأ بـ `SET LOCAL app.current_user_id`.
- **`TB-3` (قرار التنفيذ ↔ الأثر الخارجي):** يفصل `Policy Engine` بين `discussion` و`execute` قبل ملامسة أي أداة؛ وتخضع الأدوات المؤثرة لموافقة ذرية (`SELECT FOR UPDATE` + فحص TTL + `action_hash` + `idempotency_key`) وتدقيق `intent` قبل الأثر و`outcome` بعده.
- **`TB-4` (الشبكة المعزولة ↔ الإنترنت):** تمنع الشبكة الداخلية خروج `api` و`worker` و`playwright` مباشرة إلى الإنترنت؛ المنفذ الوحيد للويب هو `Egress Proxy` المعزول عن شبكات الإدارة وMetadata السحابية.
- **`TB-5` (المحتوى الخارجي ↔ تعليمات الوكيل والذاكرة):** كل مخرجات `web_fetch` و`browser_read` و`gmail_read` تُوسم بـ `untrusted_data` وتُعزل عن التعليمات؛ والحقائق المستخلصة تدخل الذاكرة بحالة `pending_review` فقط.
- **`TB-6` (`Model Gateway` ↔ المزودون / أي AI Gateway خارجي):** يمتلك `Model Gateway` الحصص الذرية ومنع المدفوع، ويعمل أي AI Gateway خارجي تحته كـ `Adapter` عديم الصلاحية.
- **`TB-7` (بيئة التشغيل ↔ التوقيع والأرشفة المستقلة):** تُعزل مفاتيح توقيع الإصدار والـ `Security Floor` عن خطوط CI الاعتيادية، وتُنسخ سجلات `audit_log` دورياً إلى وجهة Append/WORM مستقلة.

---

## 3. مصفوفة التهديدات والضوابط (`SEC-01` .. `SEC-14`)

| المعرّف | الأولوية | التهديد / سطح الهجوم | حد الثقة | الضوابط الهندسية المعتمدة | الاختبارات والـ PR |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`SEC-01`** | `P0` | تجاوز عزل البيانات (IDOR، مالك الجدول، تلوث تجمع الاتصالات، Views أو دوال `SECURITY DEFINER`، سياق `Worker`). | `TB-2` | فصل `db_owner` عن `app_user` (بلا `SUPERUSER/BYPASSRLS`) وعن `admin_role`؛ تفعيل `FORCE RLS` على جداول المستخدمين؛ معاملات قصيرة بـ `SET LOCAL` ورفض عند غياب الهوية؛ حظر قبول `user_id` من العميل؛ `security_invoker = true` للـ Views؛ ضبط `search_path` في `SECURITY DEFINER`. | `TC-SEC-01..04`, `TC-SEC-36` (`PR-1`) |
| **`SEC-02`** | `P0` | سباقات التزامن (TOCTOU) في الموافقات، التنفيذ المزدوج، تنفيذ موافقة بعد انتهاء `300s`، أو تبديل حساب الموصل/المعاملات/مخطط الأداة. | `TB-3` | حجز واستهلاك ذري في Worker عبر `SELECT ... FROM approvals WHERE id = $1 FOR UPDATE`؛ فحص `expires_at > NOW()` وقت الاستهلاك الفعلي؛ `action_hash` (SHA-256 Canonical JSON يربط المستخدم والتشغيل والخطوة والأداة وإصدار المخطط وحساب الموصل والوجهة والمعاملات و`approval_nonce`)؛ `approved_payload_snapshot` جامدة؛ `idempotency_key` فريد. | `TC-SEC-16..18`, `TC-SEC-37` (`PR-3`) |
| **`SEC-03`** | `P0` | SSRF، الوصول لخدمات Metadata أو الشبكات الخاصة، IPv4-mapped IPv6 (`::ffff:127.0.0.1`)، تمثيلات IP بديلة، IDN، DNS Rebinding، Redirects خبيثة، تزوير TLS/SNI، وقنابل فك الضغط. | `TB-4` | حظر الاتصال المباشر شبكياً عن `api`/`worker`/`playwright`؛ السماح فقط بـ `http/https` ومنفذي `80/443`؛ رفض IPv4-mapped IPv6 والتمثيلات العشرية/الثمانية/الست عشرية وIDN الملتبسة؛ إعادة فحص كل redirect (حد `3`) مع Socket Pinning؛ تحقق TLS Host/SNI؛ فحص MIME وفرض سقف `2MB` بعد فك الضغط ونسبة `10:1`؛ عزل DNS عن الشبكات الداخلية. | `TC-SEC-09..15`, `TC-SEC-38` (`PR-4`) |
| **`SEC-04`** | `P0` | إعادة استخدام Google ID Token أو `state`، تمرير `id_token` غير متحقق، أو انتحال الهوية عبر `device_id`. | `TB-1` | يصدر `POST /v1/auth/oidc/start` `state` و`nonce` عشوائيين قصيري الأجل ويخزن hash فقط؛ يمرر Android nonce إلى Credential Manager ويرسل ID Token إلى الخادم. يستهلك الخادم التحدي ذرياً ويتحقق من JWKS و`RS256` و`iss` والجمهور الدقيق `GOOGLE_WEB_CLIENT_ID` و`exp`/`iat` و`sub` وnonce أحادي الاستخدام والبريد الموثق؛ لا يوجد code/redirect أو `client_secret`؛ `device_id` للعرض فقط. | `TC-SEC-39` (`PR-2`) |
| **`SEC-05`** | `P0` | فقدان أثر التدقيق، تعديل أو حذف السجلات، أو تكرار تنفيذ فعل خارجي عند فشل كتابة `outcome` بعد وقوع الأثر. | `TB-3`, `TB-7` | تسجيل `intent` قبل الأثر وفشل مغلق عند تعذره؛ تسجيل `outcome` بعده مرتبطاً بـ `run_id/action_id/idempotency_key/request_id`؛ `REVOKE UPDATE, DELETE, TRUNCATE` عن `app_user` وفصل `audit_reader`/`audit_admin`؛ نسخ دوري لوجهة مستقلة (Append/WORM) مع سلسلة تجزئة؛ وسم `unresolved_audit_state` وقفل `idempotency_key` لإيقاف إعادة التنفيذ عند فشل `outcome` بعد الأثر. | `TC-SEC-31`, `TC-SEC-40` (`PR-5`) |
| **`SEC-06`** | `P1`/`P0` | تسرب تذاكر SSE، تجاوز التزامن، بقاء اتصال SSE بعد الخروج/الإلغاء، أو قراءة أحداث مستخدم آخر عبر `Last-Event-ID`. | `TB-1`, `TB-2` | تمرير التذكرة حصراً في `X-SSE-Ticket` (أحادية، `30s`)؛ سقف `3` اتصالات متزامنة/مستخدم؛ إبطال فوري للتذاكر والاتصالات عند `logout`/`cancel`؛ التحقق من ملكية `run_id` عند الإصدار والبث وعزل `Last-Event-ID` بـ `user_id` و`run_id`. | `TC-SEC-04`, `TC-SEC-22..24`, `TC-SEC-41` (`PR-5`) |
| **`SEC-07`** | `P1`/`P0` | سباق طلبات `POST /v1/auth/refresh` المتزامنة أو إعادة استخدام رمز تحديث مسروق. | `TB-1`, `TB-2` | معاملة `SELECT ... FOR UPDATE` على صف الرمز/العائلة لتدوير `refresh_token` ذرياً؛ أي إعادة استخدام لرمز مُدوّر مسبقاً يبطل `family_id` والجلسة كاملة فوراً ويسجل حادثة أمنية. | `TC-SEC-33`, `TC-SEC-42` (`PR-2`) |
| **`SEC-08`** | `P1` | رفع/معالجة ملفات تنفيذية مقنّعة بامتداد نصي أو أرشيفات Zip-bomb في المرفقات (P1). | `TB-5` | فحص MIME الفعلي عبر Magic Bytes، رفض الأنواع التنفيذية والخطرة، فحص أمني/تعقيم قبل المعالجة، وسقف `10MB` مع نسبة ضغط قصوى `10:1`. | `TC-SEC-43` (`PR-4`) |
| **`SEC-09`** | `P1`/`P0` | تجاوز حصص الاستخدام المجانية عند التزامن أو التحويل الصامت لمزود مدفوع عبر بوابة خارجية. | `TB-6` | امتلاك `Model Gateway` للحصص الذرية في PostgreSQL (`UPDATE ... WHERE ... RETURNING`)، دمج أي AI Gateway كـ `Adapter` فقط، ومنع التحويل المدفوع برمجياً (`allow_paid_fallback = false`). | `TC-SEC-32`, `TC-SEC-44` (`PR-3`) |
| **`SEC-10`** | `P1`/`P0` | حقن التوجيهات (`Prompt Injection`) عبر الويب أو البريد لتغيير وضع التشغيل أو تسميم الذاكرة أو تمرير أفعال غير مصرح بها. | `TB-5` | تغليف المحتوى غير الموثوق بوسوم `<untrusted_data source="...">`؛ إدخال الحقائق بحالة `pending_review` ووسم `source` فقط؛ منع `discussion` من أدوات التنفيذ عبر `Policy Engine`؛ واشتراط موافقة ذرية بـ `action_hash` للأفعال المؤثرة. | `TC-SEC-19..21`, `TC-SEC-25`, `TC-SEC-45` (`PR-4`) |
| **`SEC-11`** | `P1`/`P0` | استخراج أسرار/رموز الجلسة من النسخ الاحتياطي لأندرويد أو لقطات الشاشة أو ذاكرة التطبيق بعد الخروج أو تفكيك APK. | `TB-1` | منع أي مفاتيح LLM أو `client_secret` في APK؛ `android:allowBackup="false"` وقواعد `dataExtractionRules`؛ Keystore/EncryptedSharedPreferences للرموز و`seq`؛ `FLAG_SECURE` على الشاشات الحساسة؛ مسح الذاكرة عند `logout`. | `TC-SEC-05..08`, `TC-SEC-46` (`PR-6`) |
| **`SEC-12`** | `P1`/`P0` | تصفير عداد `seq` المحلي عند مسح بيانات تطبيق أندرويد أو إعادة التثبيت لتشغيل نسخة قديمة معرضة للخطر. | `TB-1` | التحقق المحلي بتوقيع `Ed25519` مع `seq` وسماح انقطاع `24h` للتثبيت القائم، إضافة إلى **فرض خادمي إلزامي** لمقارنة `X-App-Version-Code` مع `min_version_code` في `security_floor_state` وإرجاع `426 Upgrade Required`. | `TC-SEC-27..30`, `TC-SEC-47` (`PR-6`) |
| **`SEC-13`** | `P1`/`P0` | بقاء بيانات المستخدم بعد `DELETE /v1/account` أو إحياء حساب محذوف عند استعادة نسخة احتياطية قديمة. | `TB-2`, `TB-7` | إبطال فوري للجلسات وموصلات OAuth (P1)، حذف منطقي وتعمية PII، مسح فيزيائي خلال `30` يوماً، الاحتفاظ بـ `audit_log` معماً `180` يوماً دون نصوص محادثة خام، وجدول `deleted_accounts_tombstone` لمنع الإحياء من النسخ الاحتياطية. | `TC-SEC-47` (`PR-5`) |
| **`SEC-14`** | `P1`/`P0` | إغراق API، استنفاد الموارد بأحجام ضخمة، تعدد تشغيلات الوكيل، أو استخراج قوائم كبيرة دفعة واحدة. | `TB-1` | حدود معدل (`60 req/min` عام، `10 req/min` للمصادقة/التذاكر) في Caddy/Nginx وFastAPI، حد جسم JSON (`64KB`)، طول الرسالة (`4000` حرف)، سقف ترقيم `50`، وحد `2` تشغيلات متزامنة/مستخدم. | `TC-SEC-48` (`PR-5`) |

---

## 4. قيود الصدق المعماري وحدود النموذج
1. **عدم وجود صلاحيات نظام على الجهاز:** أندرويد بيئة عميل غير موثوقة؛ يُفترض إمكانية مسح البيانات (`SEC-12`) أو تفكيك الحزمة (`SEC-05`).
2. **حدود SQL `append-only`:** `REVOKE UPDATE, DELETE, TRUNCATE` يمنع التعديل من `app_user`، لكنه لا يحمي ضد `SUPERUSER`/`root` على المضيف؛ لذا يُعتمد على النسخ الدوري لوجهة WORM مستقلة وسلسلة التجزئة (`SEC-05`).
3. **أدوات خارج النطاق قطعياً:** `shell_exec` و`device_control` و`payment_pay` غير مسجلة في جدول `tools` (المحصور تعديله بـ `admin_role`)، وأي محاولة استدعائها تُرفض وتُطلق تنبيهاً أمنياً فورياً.

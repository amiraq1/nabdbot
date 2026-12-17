# `android/` — عميل أندرويد المستقل (`Kotlin + Jetpack Compose`)

**الحالة:** المرحلة 0 — وثيقة حدود ومسؤوليات فقط (لا يوجد كود تطبيق بعد).  
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6.4`, `6.6`, `7`, `13.1`)  
**نظام التصميم:** اعتماد **Material 3 Expressive** (Jetpack Compose) بهوية نبضية عربية `RTL-First` وفق [`ADR-009`](../docs/adr/ADR-009-material3-expressive-design.md).

---

## 1. المسؤوليات (`Responsibilities`)
- تقديم واجهة مستخدم أصلية مستقلة بـ **Kotlin + Jetpack Compose** تدعم العربية (`RTL`) بوصفها الواجهة الأساسية والإنجليزية (`LTR`/`BiDi`) بشكل أصيل (`minSdk 29`, `targetSdk 36` وفق `ADR-005`).
- إطلاق مصادقة **Google OIDC + PKCE** عبر متصفح النظام (`Custom Tabs`) باستخدام `state` و`nonce` الصادرين من الخادم وتوليد `code_verifier`/`code_challenge (S256)` محلياً، ثم تمرير `code` إلى الخادم (`SEC-04`).
- حفظ رموز الجلسة وعداد `seq` محلياً بشكل مشفر عبر **Android Keystore / EncryptedSharedPreferences**.
- إدارة اتصال البث اللحظي `SSE` عبر `OkHttp` بتمرير **`X-SSE-Ticket`** في الترويسة فقط (`ADR-001`) مع نبض `15s` وإعادة اتصال بتراجع `1s`–`30s` (بحد `5` محاولات).
- عرض بطاقات الموافقة الثابتة مع بصمة `action_hash` وعداد مهلة `300s`، وزر الإيقاف الفوري الدائم، ومراجعة الذاكرة (`pending_review` / `active` / `disabled`) مع وسم المصدر.
- التحقق من بيان `Security Floor` الموقّع بـ **`Ed25519`** محلياً مع فترة سماح `24` ساعة عند انقطاع الشبكة (`ADR-002`)، وإرسال ترويسة `X-App-Version-Code` في طلبات API.

## 2. الحدود المعمارية المخططة (`Module Boundaries`)
- `app/` — نقطة الدخول، DI، التنقل، `SecurityFloorGate`، `FLAG_SECURE`.
- `core/network/` — عميل REST، مدير `X-SSE-Ticket`، إلزامية `TLS 1.2+` (ويفضل `1.3`)، وترويسة `X-App-Version-Code`.
- `core/auth/` — إطلاق `Custom Tabs` لـ OIDC + PKCE وتخزين الجلسة في Keystore.
- `core/security/` — التحقق من توقيع `Ed25519` وحفظ `seq` المضاد للتراجع للتثبيت القائم.
- `core/ui/` و`core/model/` — نظام التصميم العربي `RTL/LTR/BiDi` ونماذج المجال المشتركة.
- `feature/{chat,approvals,memory,settings}/` — شاشات المحادثة ووضعَي `discussion`/`execute`، والموافقات، والذاكرة، والإعدادات وحذف الحساب.

## 3. الممنوعات الصارمة (`Prohibitions`)
- **ممنوع قطعياً** تضمين أي مفاتيح LLM أو أسرار OAuth (`client_secret`) أو مفاتيح توقيع خاصة في الكود أو الموارد أو `BuildConfig` (`NFR-02`, `TC-SEC-05`).
- **ممنوع** استدعاء نقطة Google Token Endpoint مباشرة من التطبيق أو مزودي الذكاء الاصطناعي أو الويب من داخل العميل خارج واجهة الخادم الخلفي.
- **ممنوع** تمرير `X-SSE-Ticket` أو `access_token` في URL أو Query String (`ADR-001`, `TC-SEC-24`).
- **ممنوع** إرسال حقل `user_id` لتحديد الهوية في طلبات API أو الاعتماد على `device_id` كإثبات هوية (`SEC-01`, `SEC-04`).
- **ممنوع** تفعيل النسخ الاحتياطي (`android:allowBackup="true"`) أو `usesCleartextTraffic` (`SEC-11`, `TC-SEC-08`).
- **ممنوع** طلب صلاحيات أو بناء قدرات خارج النطاق: خدمات إمكانية الوصول (`Accessibility`)، التحكم بالهاتف، قراءة/بث الشاشة، الدفع المالي، أو تخزين كلمات المرور (`PRD Section 1.2`).
- **ممنوع** الاعتماد على فحص `seq` المحلي وحده للحجب بعد مسح البيانات؛ يجب إرسال `X-App-Version-Code` ليفرض الخادم `min_version_code` (`SEC-12`).

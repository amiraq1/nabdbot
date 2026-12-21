# `android/` — عميل أندرويد المستقل (`Kotlin + Jetpack Compose`)

**الحالة:** عميل أندرويد يتصل بمصادقة Google OIDC/PKCE الإنتاجية وبواجهات المحادثة والموافقات والذاكرة وحذف الحساب.
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6.4`, `6.6`, `7`, `13.1`)  
**نظام التصميم:** اعتماد **Material 3 Expressive** (Jetpack Compose) بهوية نبضية عربية `RTL-First` وفق [`ADR-009`](../docs/adr/ADR-009-material3-expressive-design.md) و[`DESIGN.md`](../docs/design/DESIGN.md) و[`onboarding-motion-spec.md`](../docs/design/onboarding-motion-spec.md).

---

## 0. إعدادات البناء الحالية (`Build & SDK Setup`)
- **المعرف والحزمة (`applicationId` / `namespace`):** `com.amnabd.nabdbot`
- **اسم التطبيق (`label`):** `Nabdbot`
- **المستويات الحالية:** `minSdk = 29`, `compileSdk = 35`, `targetSdk = 35` (**مؤقت:** سيُرفع `targetSdk` إلى **`36`** وفق [`ADR-005`](../docs/adr/ADR-005-android-sdk-levels.md) عند ترقية حزمة Android SDK).
- **المكدس التقني:** Gradle `8.7`, AGP `8.6.1`, Kotlin `2.0.21` مع `org.jetbrains.kotlin.plugin.compose`, Compose BOM `2024.09.03`, `activity-compose 1.9.2`, Material 3.
- **حالة الأمان:** تُشفّر الجلسة وحالة PKCE كاملةً باستخدام AES-256-GCM ومفتاح غير قابل للتصدير في Android Keystore؛ تحفظ `SharedPreferences` قيمة IV والنص المشفّر فقط. تستخدم الواجهة `FLAG_SECURE`، والنسخ الاحتياطي وحركة HTTP غير المشفّر معطّلان.

### الوظائف المتصلة بالخادم (`Server-backed features`)
- تسجيل الدخول يرسل طلب البدء والتبادل إلى الخادم، ويفتح رابط التفويض في Custom Tab، ثم يتحقق من callback و`state` قبل التبادل. شاشة المحادثة تستخدم جلسة OIDC المخزنة بأمان؛ التدوير عند `401` مفرد ومتزامن، والخروج يبطل الجلسة لدى الخادم على أفضل وجه ويمسحها محلياً دائماً.
- يُضبط عنوان الخادم من شاشة الترحيب أو الإعدادات. حقلا رمز المطوّر ومفتاح المزوّد يظهران ويُقرآن فقط في `BuildConfig.DEBUG`؛ إصدارات Release تمسح قيمهما ولا تقبلها.
- `ApprovalScreen` يحمّل الطلبات المعلّقة من الخادم ويرسل الموافقة أو الرفض المرتبط ببصمة الإجراء؛ `MemoryScreen` يعرض حقائق الحساب ويحذفها/يعطّلها على الخادم.
- حذف الحساب في `SettingsScreen` يتطلب كتابة `DELETE MY ACCOUNT` ويرسل تأكيداً للخادم. عند النجاح تُمسح الجلسة المشفّرة ويعود التطبيق إلى الترحيب؛ فشل الاتصال يبقي الجلسة كي يمكن إعادة المحاولة.
- حذف الحساب يزيل سجلات الذاكرة والموافقات والجلسات ورموز التحديث، بينما تُحفظ سجلات التدقيق بعد إخفاء الهوية.
- يفرض `MainActivity` بوابة جلسة: من دون جلسة OIDC أو رمز تطوير في Debug لا يمكن فتح المحادثة أو الإعدادات.

### تسجيل الدخول والجلسة الآمنة (`OIDC / PKCE / Session`)
- يولّد التطبيق `code_verifier` عشوائياً عبر `SecureRandom` (32 بايت، Base64URL بلا padding) ويحسب `code_challenge` بطريقة `S256` وفق RFC 7636.
- يرسل `POST /v1/auth/oidc/start` الحقول `redirect_uri`, `code_challenge`, و`code_challenge_method: "S256"`. عنوان callback المسجل حرفياً هو `com.nabdbot.app:/oauth2redirect`.
- تُحفظ `state` و`code_verifier` وURI والمهلة داخل الحمولة المشفّرة. بعد callback تُرفض الحالة غير المطابقة أو المهلة المنتهية أو غياب `code`، وتُمسح حالة PKCE المعلّقة عند النجاح والإلغاء والخطأ.
- يرسل `POST /v1/auth/oidc/exchange` الحقول `code`, `state`, `code_verifier`, `redirect_uri`, و`device_id`. لا يتصل التطبيق مباشرة بنقطة Google token ولا يخزن `client_secret`.
- تحفظ `access_token`, `refresh_token`, `expires_at`, ومعرّف الجهاز وبيانات الحساب في سجل AES-GCM مشفّر بمفتاح Android Keystore. عند فساد النص المشفّر تُمسح الجلسة وتُرفض المصادقة.
- عند `401` لطلب موثّق، ينفذ عميل API تدويراً واحداً فقط عبر `POST /v1/auth/refresh`، ويحفظ الرموز الجديدة معاً قبل إعادة الطلب. فشل التدوير يمسح الجلسة ويعيد المستخدم إلى الترحيب. الخروج يستدعي `POST /v1/auth/logout` ويحذف الجلسة محلياً حتى دون اتصال.
- رمز المطوّر ومفتاح المزوّد قيم تطوير محلية غير مشفّرة، ومقيدان بـ`BuildConfig.DEBUG`؛ لا تظهر حقولهما ولا يمكن قراءتهما في Release.

### تعليمات البناء (`Build Instructions`)
1. تأكد من تثبيت **JDK 17** و**Android SDK Platform 35** (`platforms;android-35` و`build-tools;35.0.0`)، وضبط `ANDROID_HOME` (أو `sdk.dir` في `android/local.properties` غير المتتبع في Git).
2. شغّل البناء من مجلد `android/`:
   ```bash
   cd android
   ./gradlew assembleDebug
   ```
   (أو استخدم `gradle assembleDebug` إن لم يتوفر `gradle-wrapper.jar` محلياً بعد).
3. مخرج التجميع سيكون في:
   `android/app/build/outputs/apk/debug/app-debug.apk`

---

## 1. المسؤوليات (`Responsibilities`)
- تقديم واجهة مستخدم أصلية مستقلة بـ **Kotlin + Jetpack Compose** تدعم العربية (`RTL`) بوصفها الواجهة الأساسية والإنجليزية (`LTR`/`BiDi`) بشكل أصيل (`minSdk 29`, `targetSdk 36` وفق `ADR-005`).
- إطلاق مصادقة **Google OIDC + PKCE** عبر `Custom Tabs`، مع تحدي S256 محلي و`state` من الخادم، ثم تمرير callback إلى نقاط API الخلفية (`SEC-04`).
- حفظ الرموز وحالة PKCE في حمولة AES-256-GCM، مع مفتاح Android Keystore؛ يحتوي التخزين العادي على ciphertext وIV فقط.
- إدارة اتصال البث اللحظي `SSE` عبر `OkHttp` بتمرير **`X-SSE-Ticket`** في الترويسة فقط (`ADR-001`) مع نبض `15s` وإعادة اتصال بتراجع `1s`–`30s` (بحد `5` محاولات).
- تحميل بطاقات الموافقة من الخادم وإرسال القرار مع `action_hash`، وعرض حقائق الذاكرة مع حالتها ومصدرها مع دعم الإبطال الفردي.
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

# `android/` — عميل أندرويد المستقل (`Kotlin + Jetpack Compose`)

**الحالة:** عميل تطوير قابل للبناء مع اتصال HTTP(S) بالخادم الخلفي من شاشات المحادثة والإعدادات؛ ما زالت شاشات الموافقات والذاكرة وحذف الحساب تجريبية محلية.
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6.4`, `6.6`, `7`, `13.1`)  
**نظام التصميم:** اعتماد **Material 3 Expressive** (Jetpack Compose) بهوية نبضية عربية `RTL-First` وفق [`ADR-009`](../docs/adr/ADR-009-material3-expressive-design.md) و[`DESIGN.md`](../docs/design/DESIGN.md) و[`onboarding-motion-spec.md`](../docs/design/onboarding-motion-spec.md).

---

## 0. إعدادات البناء الحالية (`Build & SDK Setup`)
- **المعرف والحزمة (`applicationId` / `namespace`):** `com.amnabd.nabdbot`
- **اسم التطبيق (`label`):** `Nabdbot`
- **المستويات الحالية:** `minSdk = 29`, `compileSdk = 35`, `targetSdk = 35` (**مؤقت:** سيُرفع `targetSdk` إلى **`36`** وفق [`ADR-005`](../docs/adr/ADR-005-android-sdk-levels.md) عند ترقية حزمة Android SDK).
- **المكدس التقني:** Gradle `8.7`, AGP `8.6.1`, Kotlin `2.0.21` مع `org.jetbrains.kotlin.plugin.compose`, Compose BOM `2024.09.03`, `activity-compose 1.9.2`, Material 3.
- **حالة الأمان الحالية:** الاتصال بالخادم الخلفي متاح عبر `HttpURLConnection`؛ إعدادات المطوّر ومفتاح المزوّد تُخزّن في `SharedPreferences` غير مشفّر للتطوير فقط؛ النافذة تستخدم `FLAG_SECURE`، والنسخ الاحتياطي وحركة HTTP غير المشفّر معطّلان.

### ما هو متصل وما زال تجريبياً (`Wired vs. Demo-only`)
- شاشة المحادثة تتصل بواجهات API الخلفية لإرسال الرسائل، تحميل سجل المحادثات، والحذف؛ شاشة الإعدادات تسمح بإعداد عنوان الخادم ورمز التطوير واختبار الاتصال.
- `ApprovalScreen` و`MemoryScreen` يعرضان بيانات وحالة محلية تجريبية ولا ينفذان عمليات على الخادم.
- حذف الحساب في `SettingsScreen` محاكاة محلية فقط، ولا يحذف حساباً أو بيانات من الخادم.
- هذه الشريحة لا تنفذ بعد تسجيل دخول OIDC/PKCE أو تخزين جلسة إنتاجية عبر Android Keystore؛ لا تستخدم رمز التطوير أو بيانات الإعدادات غير المشفرة كاعتماد إنتاجي.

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

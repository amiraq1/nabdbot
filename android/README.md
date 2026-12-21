# `android/` — عميل أندرويد المستقل (`Kotlin + Jetpack Compose`)

**الحالة:** عميل أندرويد يستخدم Google Credential Manager لاستلام Google ID Token والتحقق منه خادمياً، مع واجهات المحادثة والموافقات والذاكرة وحذف الحساب.
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `3`, `6.4`, `6.6`, `7`, `13.1`)  
**نظام التصميم:** اعتماد **Material 3 Expressive** (Jetpack Compose) بهوية نبضية عربية `RTL-First` وفق [`ADR-009`](../docs/adr/ADR-009-material3-expressive-design.md) و[`DESIGN.md`](../docs/design/DESIGN.md) و[`onboarding-motion-spec.md`](../docs/design/onboarding-motion-spec.md).

---

## 0. إعدادات البناء الحالية (`Build & SDK Setup`)
- **المعرف والحزمة (`applicationId` / `namespace`):** `com.amnabd.nabdbot`
- **اسم التطبيق (`label`):** `Nabdbot`
- **المستويات الحالية:** `minSdk = 29`, `compileSdk = 35`, `targetSdk = 35` (**مؤقت:** سيُرفع `targetSdk` إلى **`36`** وفق [`ADR-005`](../docs/adr/ADR-005-android-sdk-levels.md) عند ترقية حزمة Android SDK).
- **المكدس التقني:** Gradle `8.7`, AGP `8.6.1`, Kotlin `2.0.21` مع `org.jetbrains.kotlin.plugin.compose`, Compose BOM `2024.09.03`, `activity-compose 1.9.2`, Material 3.
- **حالة الأمان:** تُشفّر الجلسة وتحدي `state`/`nonce` المؤقت باستخدام AES-256-GCM ومفتاح غير قابل للتصدير في Android Keystore؛ تحفظ `SharedPreferences` قيمة IV والنص المشفّر فقط. تستخدم الواجهة `FLAG_SECURE`، والنسخ الاحتياطي وحركة HTTP غير المشفّر معطّلان.

### الوظائف المتصلة بالخادم (`Server-backed features`)
- تسجيل الدخول يطلب من الخادم `state` و`nonce` أحاديي الاستخدام، ثم يستدعي Credential Manager مع `GetGoogleIdOption` ويمرر Google ID Token إلى الخادم للتحقق من JWKS. لا يوجد browser callback أو authorization code أو custom scheme. شاشة المحادثة تستخدم جلسة OIDC المخزنة بأمان؛ التدوير عند `401` مفرد ومتزامن، والخروج يبطل الجلسة لدى الخادم على أفضل وجه ويمسحها محلياً دائماً.
- يُضبط عنوان الخادم من شاشة الترحيب أو الإعدادات. حقلا رمز المطوّر ومفتاح المزوّد يظهران ويُقرآن فقط في `BuildConfig.DEBUG`؛ إصدارات Release تمسح قيمهما ولا تقبلها.
- `ApprovalScreen` يحمّل الطلبات المعلّقة من الخادم ويرسل الموافقة أو الرفض المرتبط ببصمة الإجراء؛ `MemoryScreen` يعرض حقائق الحساب ويحذفها/يعطّلها على الخادم.
- حذف الحساب في `SettingsScreen` يتطلب كتابة `DELETE MY ACCOUNT` ويرسل تأكيداً للخادم. عند النجاح تُمسح الجلسة المشفّرة ويعود التطبيق إلى الترحيب؛ فشل الاتصال يبقي الجلسة كي يمكن إعادة المحاولة.
- حذف الحساب يزيل سجلات الذاكرة والموافقات والجلسات ورموز التحديث، بينما تُحفظ سجلات التدقيق بعد إخفاء الهوية.
- يفرض `MainActivity` بوابة جلسة: من دون جلسة OIDC أو رمز تطوير في Debug لا يمكن فتح المحادثة أو الإعدادات.

### حد إعادة ضبط بيانات التطبيق (`App-data reset boundary`)
- مسح بيانات التطبيق أو إعادة تثبيته يزيل الجلسة المحلية وأي حالة أمان مخزنة محلياً؛ لا يُعد ذلك تجاوزاً لحد إصدار الخادم، لأن العميل يرسل `X-App-Version-Code` في كل طلب API ويظل الخادم هو مصدر فرض الحد الأدنى للإصدار بعد إعادة الضبط.
- لا تُضمّن مفاتيح اختبار في إصدار Release. يجب توفير مفاتيح التحقق الإنتاجية عبر إعداد بناء موثوق ومراجعته قبل إصدار التطبيق.

### تسجيل الدخول والجلسة الآمنة (`Credential Manager / ID Token / Session`)
- أنشئ **عميلين Google OAuth بالضبط** ضمن مشروع Google Cloud نفسه: (1) عميل **Web application** واحد؛ يضبط معرّفه في backend كـ `GOOGLE_WEB_CLIENT_ID` ويُمرر إلى Android كـ `-PgoogleWebClientId=...` أو عبر متغير البيئة `GOOGLE_WEB_CLIENT_ID`. هذا المعرف نفسه هو `serverClientId` في `GetGoogleIdOption` و`aud` المتوقع في الخادم. (2) عميل **Android** واحد مرتبط باسم الحزمة `com.amnabd.nabdbot` وبـ SHA-1 لشهادة التوقيع المستخدمة للبناء/التوزيع.
- استخدم تسجيل دخول فقط وبالنطاقات `openid email profile`. لا تُنشئ OAuth client secret أو redirect URI؛ لا يوجد browser flow ولا custom-scheme intent filter.
- يرسل التطبيق `POST /v1/auth/oidc/start` دون redirect أو PKCE، ويحفظ `state` و`nonce` ووقت الانتهاء فقط داخل الحمولة المشفّرة. يمرر قيمة nonce التي أصدرها الخادم مباشرة إلى `GetGoogleIdOption.Builder().setNonce(...)` مع Web Client ID في `setServerClientId(...)`.
- يرسل `POST /v1/auth/oidc/exchange` الحقول `id_token`, `state`, و`device_id`. تُمسح الحالة المعلقة عند النجاح والإلغاء والفشل؛ ولا يُحفظ ID Token في التخزين الدائم أو السجلات. يتحقق الخادم من توقيع Google JWKS والمُصدر والجمهور والوقت والبريد الموثق ومطابقة nonce أحادية الاستخدام.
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
- إطلاق مصادقة **Google Credential Manager + ID Token** مع nonce وstate من الخادم ثم تمرير ID Token إلى نقاط API الخلفية (`SEC-04`).
- حفظ الرموز وstate/nonce المؤقتين في حمولة AES-256-GCM، مع مفتاح Android Keystore؛ يحتوي التخزين العادي على ciphertext وIV فقط.
- إدارة اتصال البث اللحظي `SSE` عبر `OkHttp` بتمرير **`X-SSE-Ticket`** في الترويسة فقط (`ADR-001`) مع نبض `15s` وإعادة اتصال بتراجع `1s`–`30s` (بحد `5` محاولات).
- تحميل بطاقات الموافقة من الخادم وإرسال القرار مع `action_hash`، وعرض حقائق الذاكرة مع حالتها ومصدرها مع دعم الإبطال الفردي.
- التحقق من بيان `Security Floor` الموقّع بـ **`Ed25519`** محلياً مع فترة سماح `24` ساعة عند انقطاع الشبكة (`ADR-002`)، وإرسال ترويسة `X-App-Version-Code` في طلبات API.

## 2. الحدود المعمارية المخططة (`Module Boundaries`)
- `app/` — نقطة الدخول، DI، التنقل، `SecurityFloorGate`، `FLAG_SECURE`.
- `core/network/` — عميل REST، مدير `X-SSE-Ticket`، إلزامية `TLS 1.2+` (ويفضل `1.3`)، وترويسة `X-App-Version-Code`.
- `core/auth/` — تكامل Google Credential Manager والتحقق من التدفق وتخزين الجلسة في Keystore.
- `core/security/` — التحقق من توقيع `Ed25519` وحفظ `seq` المضاد للتراجع للتثبيت القائم.
- `core/ui/` و`core/model/` — نظام التصميم العربي `RTL/LTR/BiDi` ونماذج المجال المشتركة.
- `feature/{chat,approvals,memory,settings}/` — شاشات المحادثة ووضعَي `discussion`/`execute`، والموافقات، والذاكرة، والإعدادات وحذف الحساب.

## 3. الممنوعات الصارمة (`Prohibitions`)
- **ممنوع قطعياً** تضمين أي مفاتيح LLM أو أسرار OAuth أو مفاتيح توقيع خاصة في الكود أو الموارد أو `BuildConfig` (`NFR-02`, `TC-SEC-05`). معرّف Web OAuth عام وليس سراً.
- **ممنوع** استدعاء نقطة Google Token Endpoint مباشرة من التطبيق أو مزودي الذكاء الاصطناعي أو الويب من داخل العميل خارج واجهة الخادم الخلفي.
- **ممنوع** تمرير `X-SSE-Ticket` أو `access_token` في URL أو Query String (`ADR-001`, `TC-SEC-24`).
- **ممنوع** إرسال حقل `user_id` لتحديد الهوية في طلبات API أو الاعتماد على `device_id` كإثبات هوية (`SEC-01`, `SEC-04`).
- **ممنوع** تفعيل النسخ الاحتياطي (`android:allowBackup="true"`) أو `usesCleartextTraffic` (`SEC-11`, `TC-SEC-08`).
- **ممنوع** طلب صلاحيات أو بناء قدرات خارج النطاق: خدمات إمكانية الوصول (`Accessibility`)، التحكم بالهاتف، قراءة/بث الشاشة، الدفع المالي، أو تخزين كلمات المرور (`PRD Section 1.2`).
- **ممنوع** الاعتماد على فحص `seq` المحلي وحده للحجب بعد مسح البيانات؛ يجب إرسال `X-App-Version-Code` ليفرض الخادم `min_version_code` (`SEC-12`).

### حد إصدار التطبيق وبيان الأمان (`Security floor / update boundary`)
- يجلب التطبيق `GET /v1/security-floor` فور بدء التشغيل ثم كل ست ساعات أثناء عمل النشاط. مدة البيان الافتراضية على الخادم `86400` ثانية، ويمكن ضبطها في `config/timings.json` أو عبر `NABDBOT_SECURITY_FLOOR_TTL_SECONDS` ضمن `1..86400`؛ يتبع العميل `valid_until` الموقّع ولا يفترض مدة ثابتة. يُعاد التحقق من التوقيع على بايتات UTF-8 الأصلية قبل تحليلها، ثم تُطابق حقول الغلاف حرفياً؛ تُحفظ الحمولة والتوقيع وختمَا wall-clock و`elapsedRealtime` في تحديث SharedPreferences ذري واحد، وتُعاد مراجعة التوقيع عند كل تحميل من التخزين. فساد السجل يمسحه ويعيد السياسة إلى المنع الافتراضي.
- يجب تمرير خريطة مفاتيح التحقق العامة المثبتة صراحةً عند البناء عبر Gradle property `floorKeys` ككائن JSON `{ "key-id": "base64url-raw-32-byte-public-key" }`، ومفاتيح الإبطال عبر `revokedFloorKeys` مفصولة بفواصل. لا توجد مفاتيح خاصة أو مفاتيح golden test ضمن موارد/مصادر الإصدار. تبقى مكتبة BouncyCastle مثبتة الإصدار.
- قبل وجود بيان موثّق، تسمح طبقة `NabdbotApi` بالقراءات الآمنة وطلبات بدء/تبادل تسجيل الدخول للتهيئة، لكنها تمنع الكتابات والتنفيذ؛ فشل الجلب لا يُعد قبولاً. يكون البيان حديثاً فقط عندما `now < valid_until`؛ من `valid_until` وحتى ما قبل `valid_until + 86400s` تبقى مهلة العمل دون اتصال ويظل التنفيذ مسموحاً مع استمرار محاولة التحديث وبقاء الحد الأدنى المخزّن سارياً. عند الحد الشامل `now >= valid_until + 86400s` تظهر رسالة تحذير ويُمنع التنفيذ وإنشاء أي تشغيل عبر الرسائل (بما فيه وضع النقاش) والموافقة على التنفيذ؛ تبقى القراءات والإجراءات الأخرى مثل الرفض وحذف الذاكرة/الحساب متاحة. العمر السالب أو غير القابل للإثبات يعامل كمنتهٍ ويمنع التنفيذ. يُعاد التفعيل عند جلب بيان موثّق غير متراجع قبل حد `valid_until + 86400s`.
- إصدار أقل من `min_version_code` أو استجابة HTTP 426 يتطلب بوابة تحديث كاملة غير قابلة للإغلاق؛ تُمنع جميع طلبات الخادم، بما فيها القراءة والرفض والحذف، ولا يتاح سوى فتح صفحة التحديث أو تسجيل الخروج/المسح المحلي. يُحفظ حد 426 عبر إعادة التشغيل ولا يُرفع إلا عند تشغيل إصدار يحقق الحد الأدنى؛ لا يمكن لمسح البيانات تجاوز ذلك. إعادة ضبط بيانات التطبيق تمسح حالة منع التراجع المحلية فقط، ولا تلغي فرض الخادم عبر `X-App-Version-Code`.

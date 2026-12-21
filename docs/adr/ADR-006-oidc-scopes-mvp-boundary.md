# ADR-006: حصر MVP في نطاقات OIDC الأساسية وتأجيل Gmail/Calendar إلى P1

## الحالة
**معتمد للتخطيط**

## السياق
يستخدم Nabdbot في MVP تسجيل دخول Google عبر Android Credential Manager واستقبال Google ID Token يتحقق منه الخادم مباشرة. يقتصر طلب الهوية على `openid email profile`؛ طلب نطاقات Google الحساسة أو المقيدة (مثل Gmail وCalendar) في الإطلاق الأول يفرض مراجعة Google OAuth وتقييماً أمنياً خارجياً (CASA)، مما قد يقيّد التطبيق عند حد 100 مستخدم في وضع Testing أو يؤخر الإطلاق شهوراً. مسار ID-token لا يستخدم authorization-code redirect أو PKCE.

## القرار
حصر نطاق الإطلاق الأول (MVP — P0) في **نطاقات OIDC الأساسية (`openid email profile`)** فقط، وتأجيل نطاقات Gmail وCalendar الحساسة إلى **المرحلة اللاحقة (P1)** بعد استيفاء متطلبات مراجعة Google وتقييم CASA.

## البدائل
- **طلب نطاقات Gmail/Calendar الحساسة في MVP:** مرفوض لتسببه في حظر حد الـ 100 مستخدم في وضع Testing أو تأخير إطلاق MVP شهوراً بانتظار تقييم CASA.

## العواقب
- تسريع مسار إطلاق MVP دون عوائق التحقق الموسع من Google.
- الفصل النظيف بين مصادقة الهوية (P0) وموصلات OAuth ذات النطاق الضيق (P1) مع تأجيل أدوات `gmail_*` و`calendar_*` في `Policy Engine` حتى P1.

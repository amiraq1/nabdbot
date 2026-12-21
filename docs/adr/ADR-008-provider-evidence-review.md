# ADR-008 — مصفوفة مراجعة المزوّدين ووثائقهم الرسمية

> **حالة الإغلاق: ما تزال معلّقة.** هذه مراجعة وثائق وخطة benchmark، وليست قياسات جديدة أو موافقة على إرسال بيانات الإنتاج. تبقى `Release = NO-GO`، ولا يتغير وضع ADR-008، ولا يجوز رفع بوابة الإصدار قبل الأدلة المقاسة وموافقة المالك الصريحة.

## ما تم التحقق منه — OBSERVED

هذه المصفوفة تلخص صفحات رسمية من المزوّدين. «موثق» يعني أن صفحة المزوّد تنص على ذلك؛ لا يعني أن حساب Nabdbot الحالي مؤهل للخطة أو أن القياس الميداني نجح.

| المزوّد/الموديل | الاحتفاظ والتدريب / ZDR | حد مجاني وRPM/RPD/TPM المنشور | العربية | Tool/function calling | ما لا يزال غير محسوم |
|---|---|---|---|---|---|
| **NoMask — `solar-mini-4-5`** | صفحة الموديل تصنفه `Private` وتقول إن prompt/reply لا يُخزّنان ولا يُستخدمان للتدريب ضمن ZDR. توضح سياسة الخصوصية أن المحتوى لا يستخدمه NoMask للتدريب وأن سجلات API لا تتضمن المحتوى؛ لكن يوجد استثناء اختياري: response ناجح غير متدفق مع `Idempotency-Key` قد يُخزن حتى 24 ساعة، وقد يحتفظ مسار معالجة الموديل مؤقتاً بمدخل قابل لإعادة الاستخدام. لذلك ZDR موثق للوسم/الموديل مع قيود معلنة، وليس وعداً مطلقاً لكل مسار. | صفحة الموديل/الكتالوج الرسمي تعرض حالياً `T2: 100 RPM / 5,000,000 TPM`. توثيق API يذكر أن مفاتيح النص تشترك في حد الحساب، وأنه لا يوجد RPD منشور لهذا النص. لا تنص الصفحات على حصة مجانية API منفصلة للموديل أو تربط `T2` بمفتاح الحساب الحالي. ADR الأساسي يسجل مفتاحاً جرى اختباره سابقاً على `T1: 50 RPM / 2,000,000 TPM`؛ لا نستبدل حد قاعدة البيانات الحالي أو نعتبر صفحة عامة إثباتاً لحصة مفتاحنا. | **UNKNOWN** في الوثائق الرسمية التي راجعناها؛ لم نجد تصريح دعم عربي خاصاً بهذا الموديل. يلزم تقييم عربي فعلي. | **نعم، موثق** في بطاقة الموديل والكتالوج (`function_calling: true`) وواجهات `tools`/`tool_choice`. التطبيق هو من ينفذ الأداة بعد عودة tool call. | الحصة المجانية API الخاصة بهذا الموديل/المفتاح، حصة RPD، ومستوى tier الحالي للحساب غير مثبتة. التوافق المحدد بين سياسة ZDR العامة وطبقة free لكل طلب غير منصوص عليه بشكل مستقل. |
| **Cloudflare Workers AI — `@cf/openai/gpt-oss-120b`** | صفحة الموديل تقول صراحةً `Zero data retention: Yes`. سياسة Workers AI العامة تقول إن محتوى العميل لا يستخدم لتدريب النماذج، وإن الطلبات stateless لا تحتفظ بالمدخل/الناتج بعد اكتمال المعالجة والتسليم. توجد استثناءات/نطاقات: ميزات stateful أو تخزين يطلبه العميل، logs/caching التي يفعّلها العميل، وبعض الاستثناءات القانونية/السلامة. لم يظهر استثناء خاص بالفئة المجانية في الوثائق التي راجعناها. | حصة مجانية `10,000 Neurons/day` على Workers AI، يعاد ضبطها عند `00:00 UTC`؛ ليست عدداً ثابتاً من الطلبات. الحد العام المعلن لتوليد النص `300 RPM` إلا للموديلات التي تتطلب Workers Paid. لم تعرض الصفحات التي راجعناها RPD أو TPM لهذا الموديل ولا override خاصاً به؛ السعة الفعلية تتأثر بمزيج التوكنات وحدود الحساب. تجاوز free allowance يتطلب Workers Paid، لذلك لا يُشغّل benchmark إلا بعد تأكيد أن الحصة المجانية المتبقية كافية وأن الاختبار لن ينشئ استخداماً مدفوعاً. | **UNKNOWN** في صفحة هذا الموديل/توثيق Cloudflare الذي راجعناه؛ لا نستنتج الدعم أو الجودة من نوع النموذج. | **نعم، موثق**: صفحة الموديل تسجل `Function calling: Yes`، وواجهة `/v1/chat/completions` متاحة. دليل Cloudflare يوضح أن الاستدعاء يعيد tool call للمطوّر ليشغّله، ولا ينفذ Cloudflare أدوات العميل تلقائياً. | لا توجد حصة يومية بالطلبات أو TPM منشورة لهذا الموديل في الصفحات التي راجعناها؛ لا نعرف أي حد خاص بالحساب قد يغيّر الحد العام. جودة العربية تحتاج قياساً. |
| **NVIDIA NIM — `moonshotai/kimi-k3.1-pro`** (اسم سجل Nabdbot الداخلي `kimi-k3.1-pro`) | **UNKNOWN**: لم نتحقق من نص رسمي قابل للاستخراج يحدد مدة الاحتفاظ أو استخدام الطلبات للتدريب. صفحة الموديل تحيل إلى شروط NVIDIA API Trial؛ لا نستنتج سياسة الخصوصية من غياب النص. | **UNKNOWN**: لم نجد RPM/RPD/TPM أو رصيداً مجانياً رسمياً خاصاً بهذا الموديل. مرجع endpoint الرسمي يقول إن المسار متاح للمعاينة/playground فقط وليس للاستخدام البرمجي؛ لذا لا نعامله كواجهة benchmark قابلة للنداء حالياً. | **UNKNOWN**: الصفحة تصف إدخال النص/الصورة/الفيديو ولا تسرد العربية أو تعهداً بجودتها. | مخطط API الرسمي يتضمن `tools` كتعريفات وظائف OpenAI-compatible، لكن المرجع نفسه يقيد المسار للمعاينة/playground وليس لاستدعاءات برمجية. وجود schema لا يثبت إمكانية استخدامه من حساب الاختبار. | الوصول البرمجي، الأهلية المجانية، السياسة القانونية/الاحتفاظ، ZDR، حدود الطلبات، ودعم العربية جميعها غير محسومة. يلزم endpoint رسمي متاح برمجياً وحق وصول مجاني موثق قبل أي طلب. |

## مصادر المزوّدين الرسمية

### NoMask

- [بطاقة Solar Mini 4.5](https://nomask.ai/model/solar-mini-4-5) — هوية النموذج، `Private`، function calling، وtier المعلن.
- [كتالوج النماذج الرسمي](https://nomask.ai/llm/models.md) — `function_calling: true` وبيانات T2 للموديل.
- [سياسة الخصوصية](https://nomask.ai/privacy) و[توثيق خصوصية API](https://docs.nomask.ai/privacy) — عدم التدريب، السجلات، وحدود الاحتفاظ/Idempotency-Key.
- [Rate limits](https://docs.nomask.ai/rate-limits) و[Authentication / spending caps](https://docs.nomask.ai/authentication) — نطاق مشاركة RPM/TPM وإعداد سقف الإنفاق.
- [Chat Completions](https://docs.nomask.ai/chat-completions) و[Function Calling](https://docs.nomask.ai/function-calling) — صيغة أدوات API.

### Cloudflare

- [بطاقة `gpt-oss-120b`](https://developers.cloudflare.com/workers-ai/models/gpt-oss-120b/) — API، ZDR، function calling، Neurons لكل مليون token.
- [استخدام البيانات](https://developers.cloudflare.com/workers-ai/platform/data-usage/) — الاحتفاظ والتدريب والنطاقات المستثناة.
- [الأسعار والحصة المجانية](https://developers.cloudflare.com/workers-ai/platform/pricing/) — 10,000 Neurons/day والسعر بعد الحصة.
- [الحدود](https://developers.cloudflare.com/workers-ai/platform/limits/) و[Function calling](https://developers.cloudflare.com/workers-ai/features/function-calling/).

### NVIDIA

- [مرجع الموديل `kimi-k3.1-pro`](https://docs.api.nvidia.com/nim/reference/moonshotai-kimi-k3_1-pro) و[مرجع infer/OpenAPI](https://docs.api.nvidia.com/nim/reference/moonshotai-kimi-k3_1-pro-infer) — الاسم الدقيق، صيغة tools، وتنبيه preview/playground.
- [NVIDIA API Trial Terms](https://www.nvidia.com/en-us/agreements/enterprise-software/nvidia-api-trial-terms-of-service/) — صفحة الشروط المشار إليها من بطاقة الموديل؛ لم نتحقق من بنود retention فيها خلال هذه المراجعة.
- [كتالوج Build](https://build.nvidia.com/explore/discover) — معلومات عامة عن hosted endpoints؛ لا يحدد حصصاً للموديل المذكور.

## خطة benchmark القابلة للتكرار

الأداة [`scripts/benchmark_free_llm.py`](../../scripts/benchmark_free_llm.py) تستخدم ثلاث prompts عربية اصطناعية ثابتة، وتنفذ طلبات متسلسلة افتراضياً (`3` تكرارات لكل prompt، `128` token أقصى إخراج، ثانية فاصلة). تسجل latency، HTTP status/نجاح، token usage وrate-limit headers إن أعادها المزوّد، ومحتوى الجواب لمراجعته. لا تنفذ retries أو fallback، ولا ترسل بيانات مستخدم.

**البرنامج لا يرسل طلباً ما لم تستخدم `--run-requests` وتؤكد متغيرات أهلية free-only لكل مزود.** إذا غاب المفتاح أو تأكيد الحصة، يسجل `NOT_RUN_*` بلا نتائج؛ لا تُعرض هذه الحالات كقياس. لا توجد مفاتيح اختُبرت في هذا التحضير، ولا توجد هنا قياسات API جديدة.

تهيئة القيم بعد التحقق من لوحة الحساب/الشروط الحالية، دون وضعها في Git أو سطر الأوامر:

```bash
# NoMask: مفتاح API مع سقف إنفاق شهري مضبوط، وتأكيد أن هذا الاختبار ضمن حصة مجانية فقط.
export NOMASK_API_KEY='...'
export NOMASK_BENCH_FREE_ONLY=1

# Cloudflare: حساب صالح وحصة Neurons مجانية كافية؛ لا تستخدم إذا كان الاختبار سيولد فاتورة مدفوعة.
export CF_ACCOUNT_ID='...'
export CF_API_TOKEN='...'
export CF_FREE_QUOTA_CONFIRMED=1

# NVIDIA: لا تفعّل هذا إلا إذا صار للموديل endpoint رسمي برمجي وحق استخدام مجاني مؤكد.
export NVIDIA_API_KEY='...'
export NVIDIA_BASE_URL='https://integrate.api.nvidia.com/v1'
export NVIDIA_FREE_ACCESS_CONFIRMED=1
export NVIDIA_PROGRAMMATIC_ACCESS_CONFIRMED=1

python3 scripts/benchmark_free_llm.py \
  --run-requests --repetitions 3 --delay 1 --max-tokens 128 \
  --output /secure/adr-evidence/adr-008-benchmark.json
```

### تقييم الجودة العربية

التقييم **يدوي، وليس حكماً آلياً للنموذج نفسه**. بعد قراءة النصوص الاصطناعية، أنشئ CSV لكل `response_id` في JSON الناتج بهذه الأعمدة:

```text
response_id,factuality,clarity,grammar,arabic_register,instruction_following,notes
```

قيّم كل محور من 0 إلى 4: `0` غير صالح/خاطئ، `1` ضعيف، `2` مفهوم مع أخطاء مؤثرة، `3` جيد مع عيوب طفيفة، `4` صحيح وواضح وطبيعي ومتبع للتعليمات. استخدم مقيمَين يجيدان العربية عند تقرير اختيار المزوّد النهائي؛ احتفظ بتقييم كل مقيم منفصلاً قبل حساب المتوسط. أرفق أمثلة الإخفاقات ولا تعتمد المتوسط وحده.

```bash
python3 scripts/benchmark_free_llm.py \
  --score-results /secure/adr-evidence/adr-008-benchmark.json \
  --ratings-csv /secure/adr-evidence/adr-008-arabic-ratings.csv \
  --scored-output /secure/adr-evidence/adr-008-benchmark-scored.json
```

لا يقيس هذا الاختبار الحصة القصوى عبر إرسال burst، ولا يثبت دعم العربية رسمياً أو ZDR؛ الاستخدام المقصود هو latency/نجاح الطلبات وجودة مخرجات عربية اصطناعية ضمن حصة منخفضة ومؤكدة. تبقى حدود المزود كما تعلنها الوثائق مؤشرات لا بديلاً عن quota headers/لوحة الحساب.

## UNKNOWN — ما يلزم لإكمال القياسات الحقيقية

1. مفتاح NoMask للاختبار، مع سقف إنفاق شهري مضبوط في الحساب، وتأكيد أن الاستدعاءات ضمن حصة مجانية فقط. كما يلزم معرفة tier الفعلي لهذا المفتاح؛ سجل ADR السابق `T1` يختلف عن tier `T2` المعروض علناً حالياً.
2. `CF_ACCOUNT_ID` و`CF_API_TOKEN` بعد إعادة فحص/تدوير الاعتماد السابق، مع تأكيد من لوحة Cloudflare أن رصيد Neurons المجاني المتبقي يكفي للاختبار وأنه لا يترتب عليه استخدام مدفوع.
3. لـ NVIDIA: مفتاح **وendpoint رسمي متاح برمجياً** وحق وصول مجاني مثبت؛ المرجع الرسمي الحالي يقول preview/playground فقط. مفتاح وحده لا يكفي.
4. بعد تشغيل benchmark: سجلات JSON الأصلية، تقييم بشري عربي لكل `response_id`، وقرار المالك بشأن المرشح الأول/الاحتياط ومعايير القبول. لا تُغيّر حالة ADR-008 أو بوابة Release قبل الموافقة الصريحة.

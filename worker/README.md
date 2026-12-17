# `worker/` — المعالج غير المتزامن ومنفذ الأدوات (`Worker & Orchestrator`)

**الحالة:** المرحلة 0 — وثيقة حدود ومسؤوليات فقط (لا يوجد كود تطبيق بعد).  
**المرجع:** [`docs/PRD-v1.3.md`](../docs/PRD-v1.3.md) (الأقسام `1.3`, `5`, `6.1`, `6.2`, `6.3`, `6.5`, `7`)

---

## 1. المسؤوليات (`Responsibilities`)
- استهلاك مهام `Queue` و`outbox_events` وتشغيل حلقة التنفيذ (`Orchestrator`) ضمن سقف **`600` ثانية** للتنفيذ الفعلي فقط (مع توقف العداد أثناء `awaiting_approval` وإنهاء التشغيل بـ `timed_out` في Orchestrator عند التجاوز).
- الانتقال إلى سياق المستخدم في PostgreSQL بدور **`app_user`** وضبط `SET LOCAL app.current_user_id` داخل معاملة قصيرة لكل مهمة مستخدم (`SEC-01`).
- تنفيذ الاستهلاك الذري للموافقات داخل معاملة واحدة عبر **`SELECT ... FROM approvals WHERE id = $1 FOR UPDATE`** مع التحقق لحظة الاستهلاك الفعلي من: الحالة `approved`، وصلاحية TTL (`expires_at > NOW()` لـ `300s`)، وتطابق `action_hash` (شاملاً `tool_schema_version` و`connector_account_id` و`destination`)، ثم التحول إلى `consumed` وربط `idempotency_key` فريد (`SEC-02`).
- كتابة سجل `intent` في `audit_log` قبل ملامسة أي أداة أو شبكة (بمبدأ `Fail-Closed`)، وكتابة `outcome` بعد التنفيذ؛ وفي حال نجاح الأثر وفشل تسجيل `outcome`، وسم التشغيل والخطوة بـ **`unresolved_audit_state`** وقفل `idempotency_key` وإيقاف أي إعادة تنفيذ تلقائية (`SEC-05`).
- تنفيذ أداة `web_fetch` (P0) عبر `Egress Proxy` حصراً، وتغليف مخرجات الويب والموصلات بوسوم `<untrusted_data source="...">` لمنع حقن التوجيهات (`SEC-10`).
- تشغيل حاويات **`Playwright Sandbox`** المعزولة في P1 ضمن حدود `60s / 512MB RAM / 1 vCPU` وخلف `Egress Proxy` فقط.
- تشغيل المهام الدورية المجدولة: حذف `run_events` الأقدم من `7` أيام، وتطهير بيانات الحسابات المحذوفة خلال `30` يوماً (`ADR-004`).

## 2. الحدود المعمارية المخططة (`Module Boundaries`)
- `consumer/` — استهلاك `Queue` و`Outbox` وتبديل السياق إلى `app_user` عبر `SET LOCAL`.
- `orchestrator/` — حلقة التنفيذ (`600s` active exec)، التحقق الذري `FOR UPDATE` للموافقات، وإدارة حالة `unresolved_audit_state`.
- `tools/` — منفذ الأدوات المصرّح بها عبر `Policy Engine` (`web_fetch` عبر `Egress Proxy`، عزل `untrusted_data`، وأدوات P1 لاحقاً).
- `sandbox/` — مشغل حاويات `Playwright` المعزولة لمرحلة P1.

## 3. الممنوعات الصارمة (`Prohibitions`)
- **ممنوع قطعياً** أي اتصال شبكي مباشر من `worker` أو `playwright` إلى الإنترنت العام؛ يمر كل خروج ويب عبر `Egress Proxy` حصراً (`SEC-03`).
- **ممنوع** تنفيذ أي أداة تتطلب موافقة دون حجز ذري `FOR UPDATE` وفحص `expires_at > NOW()` وتطابق `action_hash` داخل العامل نفسه لحظة التنفيذ (`SEC-02`, `TC-SEC-37`).
- **ممنوع** تنفيذ أي أداة في وضع `discussion` تخالف جدول `Policy Engine`، أو تسجيل/تنفيذ الأدوات المحظورة خارج النطاق (`shell_exec`, `device_control`, `payment_pay`) (`Section 1.3`).
- **ممنوع** إعادة تنفيذ فعل خارجي تلقائياً بعد دخوله حالة `unresolved_audit_state` (`SEC-05`, `TC-SEC-40`).
- **ممنوع** تشغيل استعلامات بيانات المستخدمين دون `SET LOCAL app.current_user_id` أو باستخدام دور `db_owner` / `BYPASSRLS` (`SEC-01`, `TC-SEC-36`).
- **ممنوع** الترويج التلقائي لحقائق `memory_propose` إلى `active` أو استدعاء مزودات LLM خارج `Model Gateway` (`FR-10`, `NFR-13`).

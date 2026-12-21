package com.amnabd.nabdbot.data

import com.amnabd.nabdbot.BuildConfig

/** Process-wide API gate. Safe reads and onboarding authentication remain available before a floor. */
internal object ApiSecurityPolicy {
    @Volatile var minimumVersionCode: Long = Long.MAX_VALUE
    @Volatile var initialized: Boolean = false
    @Volatile var executeAllowed: Boolean = false
    @Volatile var hardUpgradeRequired: Boolean = false
    @Volatile var floorAge: FloorAge? = null
    @Volatile var stateListener: (() -> Unit)? = null
    @Volatile var onHardUpgradeMinimum: ((Long) -> Unit)? = null

    fun reset() {
        initialized = false
        minimumVersionCode = Long.MAX_VALUE
        executeAllowed = false
        hardUpgradeRequired = false
        floorAge = null
        stateListener?.invoke()
    }

    fun apply(floor: VerifiedFloor, wall: Long = System.currentTimeMillis(), elapsed: Long = android.os.SystemClock.elapsedRealtime()) {
        minimumVersionCode = floor.minVersionCode
        initialized = true
        hardUpgradeRequired = BuildConfig.VERSION_CODE.toLong() < floor.minVersionCode
        floorAge = SecurityFloor.age(floor, wall, elapsed)
        executeAllowed = !hardUpgradeRequired && floorAge != FloorAge.EXPIRED
        stateListener?.invoke()
    }

    fun refreshAge(floor: VerifiedFloor?, wall: Long = System.currentTimeMillis(), elapsed: Long = android.os.SystemClock.elapsedRealtime()) {
        if (floor == null) {
            initialized = false
            floorAge = null
            executeAllowed = false
        } else {
            initialized = true
            minimumVersionCode = maxOf(minimumVersionCode.takeIf { it != Long.MAX_VALUE } ?: 0L, floor.minVersionCode)
            hardUpgradeRequired = BuildConfig.VERSION_CODE.toLong() < minimumVersionCode
            floorAge = SecurityFloor.age(floor, wall, elapsed)
            executeAllowed = !hardUpgradeRequired && floorAge != FloorAge.EXPIRED
        }
        stateListener?.invoke()
    }

    fun requireRequest(method: String, path: String, body: String? = null) {
        if (hardUpgradeRequired || (minimumVersionCode != Long.MAX_VALUE && BuildConfig.VERSION_CODE.toLong() < minimumVersionCode)) {
            hardUpgradeRequired = true
            throw BackendException(426, "يلزم تحديث التطبيق قبل استخدام الخادم.")
        }
        val isRead = method.equals("GET", true) || method.equals("HEAD", true)
        val onboardingAuth = path.startsWith("/v1/auth/oidc/")
        val isRunCreation = method.equals("POST", true) &&
            Regex("^/v1/conversations/[^/]+/messages$").matches(path)
        val requiresFreshFloor = isRunCreation || body?.contains("\"mode\":\"execute\"") == true ||
            (method.equals("POST", true) && path == "/v1/conversations" && body?.contains("\"default_mode\":\"execute\"") == true) ||
            (method.equals("POST", true) && path.endsWith("/decision") && body?.contains("\"decision\":\"approve\"") == true)
        if (requiresFreshFloor && !executeAllowed) throw BackendException(0, "التنفيذ وإنشاء التشغيل متوقفان مؤقتاً حتى تحديث بيان الأمان.")
        if (!initialized && !isRead && !onboardingAuth) throw BackendException(0, "يلزم الاتصال للتحقق من بيان الأمان قبل هذا الإجراء.")
    }
}

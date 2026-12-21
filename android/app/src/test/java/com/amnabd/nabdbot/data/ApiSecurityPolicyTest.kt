package com.amnabd.nabdbot.data

import com.amnabd.nabdbot.BuildConfig
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ApiSecurityPolicyTest {
    @After fun reset() { ApiSecurityPolicy.reset(); ApiSecurityPolicy.minimumVersionCode = Long.MAX_VALUE }

    @Test fun noFloorPermitsReadsAndOnboardingButBlocksWritesAndExecution() {
        ApiSecurityPolicy.reset()
        ApiSecurityPolicy.requireRequest("GET", "/v1/conversations")
        ApiSecurityPolicy.requireRequest("POST", "/v1/auth/oidc/start", "{}")
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/memories", "{}") }
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/conversations", "{\"default_mode\":\"execute\"}") }
        assertFalse(ApiSecurityPolicy.executeAllowed)
    }

    @Test fun expiredGraceBlocksOnlyExecutionAndApprovalWhileOrdinaryActionsRemainAvailable() {
        ApiSecurityPolicy.initialized = true
        ApiSecurityPolicy.executeAllowed = false
        ApiSecurityPolicy.minimumVersionCode = BuildConfig.VERSION_CODE.toLong()
        ApiSecurityPolicy.hardUpgradeRequired = false
        ApiSecurityPolicy.requireRequest("GET", "/v1/memories")
        ApiSecurityPolicy.requireRequest("DELETE", "/v1/account", "{}")
        ApiSecurityPolicy.requireRequest("POST", "/v1/approvals/a/decision", "{\"decision\":\"reject\"}")
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/approvals/a/decision", "{\"decision\":\"approve\"}") }
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/conversations", "{\"default_mode\":\"execute\"}") }
        assertDenied {
            ApiSecurityPolicy.requireRequest(
                "POST", "/v1/conversations/c1/messages", "{\"content\":\"hello\",\"mode\":\"discussion\"}"
            )
        }
    }

    @Test fun messageRunCreationRemainsAllowedWhileExecutionIsAllowed() {
        ApiSecurityPolicy.initialized = true
        ApiSecurityPolicy.executeAllowed = true
        ApiSecurityPolicy.minimumVersionCode = BuildConfig.VERSION_CODE.toLong()
        ApiSecurityPolicy.hardUpgradeRequired = false
        ApiSecurityPolicy.requireRequest(
            "POST", "/v1/conversations/c1/messages", "{\"content\":\"hello\",\"mode\":\"discussion\"}"
        )
    }

    @Test fun minimumVersionComparisonIsInclusiveAndHardGateStopsReads() {
        ApiSecurityPolicy.initialized = true
        ApiSecurityPolicy.minimumVersionCode = BuildConfig.VERSION_CODE.toLong()
        ApiSecurityPolicy.hardUpgradeRequired = false
        ApiSecurityPolicy.requireRequest("GET", "/v1/conversations")
        ApiSecurityPolicy.minimumVersionCode = BuildConfig.VERSION_CODE.toLong() + 1L
        assertDenied { ApiSecurityPolicy.requireRequest("GET", "/v1/conversations") }
        assertTrue(ApiSecurityPolicy.hardUpgradeRequired)
        assertEquals(426, runCatching { ApiSecurityPolicy.requireRequest("GET", "/healthz") }.exceptionOrNull()?.let { (it as BackendException).code })
    }

    @Test fun hardUpgradeBlocksChatApprovalMemoryAccountAndServerLogoutActions() {
        ApiSecurityPolicy.initialized = true
        ApiSecurityPolicy.minimumVersionCode = BuildConfig.VERSION_CODE.toLong() + 1L
        ApiSecurityPolicy.hardUpgradeRequired = true

        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/conversations/c1/messages", "{\"content\":\"hello\",\"mode\":\"discussion\"}") }
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/approvals/a/decision", "{\"decision\":\"reject\"}") }
        assertDenied { ApiSecurityPolicy.requireRequest("DELETE", "/v1/memories/m1") }
        assertDenied { ApiSecurityPolicy.requireRequest("DELETE", "/v1/account", "{}") }
        assertDenied { ApiSecurityPolicy.requireRequest("POST", "/v1/auth/logout", "{}") }
    }

    private fun assertDenied(block: () -> Unit) {
        val result = runCatching(block)
        assertTrue("expected request policy rejection", result.isFailure)
    }
}

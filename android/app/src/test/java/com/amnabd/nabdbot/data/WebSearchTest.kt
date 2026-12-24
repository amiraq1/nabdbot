package com.amnabd.nabdbot.data

import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WebSearchTest {
    @Test
    fun buildsHttpsDuckDuckGoUrlAndEncodesQuery() {
        val url = buildWebSearchUrl("  بحث Android + Kotlin & Compose  ")

        assertTrue(url.startsWith("https://duckduckgo.com/?q="))
        val encodedQuery = url.substringAfter("?q=")
        assertEquals(
            "بحث Android + Kotlin & Compose",
            URLDecoder.decode(encodedQuery, StandardCharsets.UTF_8.name())
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsBlankQuery() {
        buildWebSearchUrl("   ")
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsQueryLongerThan512Characters() {
        buildWebSearchUrl("x".repeat(513))
    }

    @Test
    fun extractsExplicitArabicSearchRequest() {
        assertEquals(
            "طريقة إنشاء تطبيق Android",
            extractExplicitWebSearchQuery("ابحث على الويب عن: طريقة إنشاء تطبيق Android")
        )
    }

    @Test
    fun extractsExplicitEnglishSearchRequest() {
        assertEquals(
            "Kotlin Compose navigation",
            extractExplicitWebSearchQuery("Search the web for Kotlin Compose navigation")
        )
    }

    @Test
    fun rejectsEnglishSearchPrefixesAttachedToLongerWords() {
        assertNull(extractExplicitWebSearchQuery("look upstairs"))
        assertNull(extractExplicitWebSearchQuery("search forensics"))
        assertNull(extractExplicitWebSearchQuery("search for2026"))
        assertNull(extractExplicitWebSearchQuery("search for_query"))
    }

    @Test
    fun rejectsArabicSearchPrefixesAttachedToLongerWords() {
        assertNull(extractExplicitWebSearchQuery("ابحث عنالطقس"))
        assertNull(extractExplicitWebSearchQuery("ابحث في الإنترنتعنالطقس"))
    }

    @Test
    fun acceptsWhitespaceAndPunctuationBoundariesInBothLanguages() {
        assertEquals("weather today", extractExplicitWebSearchQuery("search for weather today"))
        assertEquals("weather today", extractExplicitWebSearchQuery("search for،weather today"))
        assertEquals("الطقس اليوم", extractExplicitWebSearchQuery("ابحث عن: الطقس اليوم"))
        assertEquals("الطقس اليوم", extractExplicitWebSearchQuery("ابحث عن،الطقس اليوم"))
    }

    @Test
    fun ordinaryOrNonLeadingSearchMentionsDoNotTriggerBrowserSearch() {
        assertNull(extractExplicitWebSearchQuery("اشرح لي كيف أبحث على الويب عن هذا الموضوع"))
        assertNull(extractExplicitWebSearchQuery("هل بحثت على الويب؟"))
        assertNull(extractExplicitWebSearchQuery("ابحث على الويب عن"))
    }
}

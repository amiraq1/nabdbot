package com.amnabd.nabdbot.data

import java.net.URLEncoder
import java.nio.charset.StandardCharsets

private const val MAX_WEB_SEARCH_QUERY_CHARS = 512

private val EXPLICIT_WEB_SEARCH_PREFIXES = listOf(
    "من فضلك ابحث على الويب عن",
    "لو سمحت ابحث على الويب عن",
    "ابحث على الويب عن",
    "ابحث في الويب عن",
    "ابحث في الإنترنت عن",
    "ابحث على الإنترنت عن",
    "ابحث عن",
    "ابحث على الويب",
    "ابحث في الويب",
    "ابحث في الإنترنت",
    "ابحث على الإنترنت",
    "please search the web for",
    "can you search the web for",
    "could you search the web for",
    "search the web for",
    "search online for",
    "search for",
    "look up online",
    "look up",
    "search the web",
    "search online"
)

/** Returns a query only when a message starts with an explicit web-search command. */
internal fun extractExplicitWebSearchQuery(message: String): String? {
    val normalized = message.trim()
    val prefix = EXPLICIT_WEB_SEARCH_PREFIXES.firstOrNull {
        normalized.startsWith(it, ignoreCase = true)
    } ?: return null
    val query = normalized.drop(prefix.length).trimStart { character ->
        character.isWhitespace() || character in ":：-–—"
    }
    return query.takeIf { it.isNotBlank() }
}

/** Builds a DuckDuckGo search URL; callers must invoke it only after an explicit user request. */
internal fun buildWebSearchUrl(query: String): String {
    val normalized = query.trim()
    require(normalized.isNotEmpty()) { "Search query must not be blank." }
    require(normalized.length <= MAX_WEB_SEARCH_QUERY_CHARS) {
        "Search query exceeds $MAX_WEB_SEARCH_QUERY_CHARS characters."
    }
    val encodedQuery = URLEncoder.encode(normalized, StandardCharsets.UTF_8.name())
    return "https://duckduckgo.com/?q=$encodedQuery"
}

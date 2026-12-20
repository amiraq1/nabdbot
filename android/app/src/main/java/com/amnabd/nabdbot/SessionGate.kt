package com.amnabd.nabdbot

/** An unauthenticated user can only land on onboarding; authenticated navigation stays unchanged. */
internal fun sessionGateDestination(
    isAuthenticated: Boolean,
    requested: NabdbotDestination
): NabdbotDestination = if (isAuthenticated) requested else NabdbotDestination.ONBOARDING

/** Developer credentials count only in debug builds and are never accepted in release. */
internal fun isDeveloperCredentialEnabled(debugBuild: Boolean, credential: String): Boolean =
    debugBuild && credential.isNotBlank()

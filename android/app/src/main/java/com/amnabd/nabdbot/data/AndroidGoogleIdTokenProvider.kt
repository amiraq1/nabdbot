package com.amnabd.nabdbot.data

import android.content.Context
import androidx.credentials.CredentialManager
import androidx.credentials.CustomCredential
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.GetCredentialCancellationException
import com.google.android.libraries.identity.googleid.GetGoogleIdOption
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential

/** Google sign-in only: no browser redirect, authorization code, client secret, or custom scheme. */
internal class AndroidGoogleIdTokenProvider(
    private val context: Context
) : GoogleIdTokenProvider {
    override suspend fun getIdToken(serverClientId: String, nonce: String): String {
        require(serverClientId.isNotBlank())
        require(nonce.isNotBlank())

        val googleOption = GetGoogleIdOption.Builder()
            .setServerClientId(serverClientId)
            .setNonce(nonce)
            .setFilterByAuthorizedAccounts(false)
            .build()
        val request = GetCredentialRequest.Builder()
            .addCredentialOption(googleOption)
            .build()

        val response = try {
            CredentialManager.create(context).getCredential(context, request)
        } catch (cancelled: GetCredentialCancellationException) {
            throw cancelled
        }
        val credential = response.credential
        if (credential is CustomCredential &&
            credential.type == GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL
        ) {
            return GoogleIdTokenCredential.createFrom(credential.data).idToken
        }
        throw IllegalStateException("Google did not return an ID token credential.")
    }
}

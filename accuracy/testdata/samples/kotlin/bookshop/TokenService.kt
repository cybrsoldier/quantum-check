package com.example.bookshop.auth

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.auth0.jwt.interfaces.JWTVerifier
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.jwt.JWTPrincipal
import io.ktor.server.auth.jwt.jwt
import java.security.KeyPair
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant

private const val ISSUER = "https://accounts.bookshop.example.com"

data class TokenSettings(
    val algorithm: String,
    val keyId: String,
    val supplierSecret: String,
    val lifetime: Duration = Duration.ofMinutes(15),
)

class TokenService(private val settings: TokenSettings, keys: KeyPair) {

    private val algorithm: Algorithm = when (settings.algorithm) {
        "RS256" -> Algorithm.RSA256(keys.public as RSAPublicKey, keys.private as RSAPrivateKey)
        "ES256" -> Algorithm.ECDSA256(keys.public as ECPublicKey, keys.private as ECPrivateKey)
        else -> error("Token algorithm ${settings.algorithm} is not supported, use RS256 or ES256")
    }

    val verifier: JWTVerifier = JWT.require(algorithm)
        .withIssuer(ISSUER)
        .acceptLeeway(5)
        .build()

    fun issue(customerId: Long, roles: List<String>): String = JWT.create()
        .withKeyId(settings.keyId)
        .withIssuer(ISSUER)
        .withSubject(customerId.toString())
        .withArrayClaim("roles", roles.toTypedArray())
        .withExpiresAt(Instant.now() + settings.lifetime)
        .sign(algorithm)
}

fun Application.installTokens(tokens: TokenService, settings: TokenSettings) {
    install(Authentication) {
        jwt("customer") {
            verifier(tokens.verifier)
            validate { credential ->
                credential.payload.takeIf { it.subject != null }?.let(::JWTPrincipal)
            }
        }
        jwt("supplier") {
            verifier("https://suppliers.example.com", "bookshop", Algorithm.HMAC512(settings.supplierSecret))
            validate { JWTPrincipal(it.payload) }
        }
    }
}

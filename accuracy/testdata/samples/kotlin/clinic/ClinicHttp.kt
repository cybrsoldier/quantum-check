package com.example.clinic.network

import com.example.clinic.BuildConfig
import java.security.Security
import java.security.cert.X509Certificate
import java.time.Duration
import okhttp3.CipherSuite
import okhttp3.ConnectionSpec
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import okhttp3.tls.HandshakeCertificates
import org.conscrypt.Conscrypt

enum class Site(val label: String, private val host: String) {
    MAIN("Main building", "main.clinic.example.com"),
    ECC("Emergency Care Centre", "emergency.clinic.example.com"),
    DES("Day Eye Surgery", "eyes.clinic.example.com");

    fun url(path: String): HttpUrl = "https://$host/v3/$path".toHttpUrl()
}

object ClinicHttp {

    private val strict = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
        .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
        .build()

    // The blood analyser in the lab got its last update in 2012.
    private val analyser = ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS)
        .tlsVersions(TlsVersion.TLS_1_0)
        .cipherSuites(CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA)
        .build()

    private val client by lazy {
        Security.insertProviderAt(Conscrypt.newProvider(), 1)
        OkHttpClient.Builder()
            .callTimeout(Duration.ofSeconds(20))
            .connectionSpecs(listOf(strict))
            .addInterceptor { chain ->
                val request = chain.request().newBuilder()
                    .header("User-Agent", "clinic-android/${BuildConfig.VERSION_NAME}")
                    .build()
                chain.proceed(request)
            }
            .build()
    }

    fun forPatients(): OkHttpClient = client

    fun forAnalyser(certificate: X509Certificate): OkHttpClient {
        val trusted = HandshakeCertificates.Builder().addTrustedCertificate(certificate).build()
        return client.newBuilder()
            .sslSocketFactory(trusted.sslSocketFactory(), trusted.trustManager)
            .connectionSpecs(listOf(analyser))
            .build()
    }
}

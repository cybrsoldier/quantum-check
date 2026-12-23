# Kotlin and Android: post quantum key exchange, and X-Wing for your own data

**Needs:** on a server or a computer, JDK 27, or JDK 25 from 25.0.5 on. In an Android app, Android 17, or Conscrypt 2.10.0 or newer for older phones. For your own data, Tink 1.24.0 or newer.

## Change

**TLS.** What to do depends on where your program runs, and on the library that makes the connection:

| Your program | What to do |
| --- | --- |
| On a server or a computer, with OkHttp, `HttpClient` of Java or Ktor | The JDK makes the connection. With the versions above, it offers `X25519MLKEM768` by itself |
| An Android app, with OkHttp, Retrofit, `HttpsURLConnection`, or Ktor with the `OkHttp` or `Android` engine | The system makes the connection. Android 17 knows the new method, but does not offer it by itself yet. See below |
| With gRPC or Firestore | In an Android app, use `grpc-okhttp` 1.82.0 or newer, or Firestore 27.0.0 or newer. Older ones stop at TLS 1.2. Then do the step for Android below. On a server or a computer, `grpc-okhttp` always stops at TLS 1.2. Use `grpc-netty-shaded` there, and test it |
| A Ktor client with the `CIO` engine | This engine has its own TLS, which stops at TLS 1.2. Use another one, such as `OkHttp` |
| On an iPhone or a Mac, with the `Darwin` engine of Ktor | The system offers it by itself from iOS 26 and macOS 26 on |

If your server stands behind nginx, Apache or a load balancer, the key exchange with visitors happens there. See `quantum-check fix nginx`.

Then look for these in your code, because they turn the method off:

1. A `ConnectionSpec` for OkHttp with `TlsVersion.TLS_1_2` as the highest version. The new method needs TLS 1.3. Use `ConnectionSpec.MODERN_TLS`, which has both.
2. `enabledProtocols` or `protocols` without `TLSv1.3`, or `SSLContext.getInstance("TLSv1.2")`. Write `SSLContext.getInstance("TLS")`.
3. A list of your own: `namedGroups` in `SSLParameters`, or the property `jdk.tls.namedGroups`. Remove it, or put `X25519MLKEM768` first.

**An Android app.** Add this to your `Application`. On Android 17, it turns on the method that the system already has. On older phones, from Android 5 on, your app brings Conscrypt, the TLS library of Android, in a version that offers the method by itself:

```kotlin
// In build.gradle.kts: implementation("org.conscrypt:conscrypt-android:2.10.0")
override fun attachBaseContext(base: Context) {
    super.attachBaseContext(base)
    if (Build.VERSION.SDK_INT >= 37) {
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1,secp384r1")
    } else {
        Security.insertProviderAt(Conscrypt.newProvider(), 1)
    }
}
```

- **Do it there, not in `onCreate`.** Some libraries start before `onCreate`. After an early connection, `HttpsURLConnection` stays with the old library, and so does an `OkHttpClient` that was made before.
- **What Conscrypt changes.** It becomes the first choice for all cryptography of Java in your app, not only for TLS, and makes the app a few megabytes larger. From then on you bring its security updates to your users, so keep it up to date.
- **Do not use it on Android 17.** There it turns off Encrypted Client Hello, which hides the name of the server.
- **Without Conscrypt,** the line for Android 17 is a good start. Older phones then stay with the old key exchange.
- **With Google Play services:** if your app calls `ProviderInstaller.installIfNeeded`, that library can take the first place again. Test it.

Google is preparing to turn the method on for all apps. Remove the line for Android 17 when that is there, so that your app follows the system again.

This protects what someone records today and wants to read later. When the other side does not know the new method, the connection normally still works, with the old key exchange.

**Your own data.** Is your RSA or elliptic curve key there to sign? Then see `quantum-check fix signatures`. From Android 17 on, the Android Keystore can make ML-DSA keys, on phones whose hardware supports it. Those have a value of 500 or more for `PackageManager.FEATURE_HARDWARE_KEYSTORE`. If your key encrypts, or agrees on a key for data that you store or send, this part is for you.

Do two programs agree on a key while both are online, with `KeyAgreement`? Then use TLS 1.3 with the new method in place of your own exchange. Do not swap the call for the example below. With one fixed key pair, someone who gets the private key later can read every recorded talk.

Tink, a library from Google, has X-Wing, which joins ML-KEM-768 and X25519. Where the sender has only the public key, it replaces `Cipher` with `RSA/ECB/PKCS1Padding` or `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`. It also replaces `ECIES` and `DHKEM`, which Tink has as well:

```kotlin
import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.hybrid.HybridConfig2026
import com.google.crypto.tink.hybrid.PredefinedHybridParameters

val config = HybridConfig2026.get()

// Once: make the keys. The sender gets only publicKeys.
val privateKeys = KeysetHandle.generateNew(
    PredefinedHybridParameters.HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305, config)
val publicKeys = privateKeys.publicKeysetHandle

// The sender. The purpose is not secret, and must be the same on both sides.
val purpose = "invoice 42".toByteArray()
val sealed = publicKeys.getPrimitive(config, HybridEncrypt::class.java)
    .encrypt("the text".toByteArray(), purpose)

// The owner of the private key. A wrong key or changed data gives an error.
val text = privateKeys.getPrimitive(config, HybridDecrypt::class.java)
    .decrypt(sealed, purpose)
```

These keys are gone when the program ends, so save them. This is for Android. On a server, use the key of your key service in place of the Android Keystore:

```kotlin
// Send this to the sender. It holds no secret.
val forSender = TinkProtoKeysetFormat.serializeKeysetWithoutSecret(publicKeys, config)

// Save this. A key in the Android Keystore encrypts it.
if (!AndroidKeystore.hasKey("my_key")) AndroidKeystore.generateNewAes256GcmKey("my_key")
val lock = AndroidKeystore.getAead("my_key")
val stored = TinkProtoKeysetFormat.serializeEncryptedKeyset(privateKeys, lock, ByteArray(0), config)

// Later: read it again.
val again = TinkProtoKeysetFormat.parseEncryptedKeyset(stored, lock, ByteArray(0), config)
```

- **On a server or a computer,** add `com.google.crypto.tink:tink` and `org.conscrypt:conscrypt-openjdk-uber`, and call `Security.addProvider(Conscrypt.newProvider())` once at the start.
- **On Android,** add `com.google.crypto.tink:tink-android`. X-Wing works from Android 17 on, and on Android 12 and newer with SDK Extensions 22. On other phones it gives an error, also when your app brings Conscrypt. Keep the old way for those until then.
- **Is your RSA key in the Android Keystore today?** Then it never enters your app. The Keystore has no X-Wing yet, so the new private key is in the memory of your app while you use it.
- **A new phone.** A key in the Android Keystore cannot leave the phone, so the private keys that you saved with it cannot be read on another one.
- **Who sent it?** This does not say it. Anyone with the public key can write a valid message. If that matters, let the sender sign it too.
- **The public key** must reach the sender in a way that nobody can change.
- **Go live in two steps.** First a version that reads both and still writes the old form, then one that writes the new form. Users update at different times.
- **What you encrypted before** stays readable only with the old key. Encrypt it again with the new one, and keep the old key until that is done.

An AES key of 256 bits in the Android Keystore can stay as it is.

## Test

**Any program or app.** Let it load this address, and look for the line that starts with `kex=`. The page belongs to Cloudflare and shows how the connection was made:

```text
https://www.cloudflare.com/cdn-cgi/trace
```

| Line | Meaning |
| --- | --- |
| `tls=TLSv1.2` | Look at this first. TLS 1.3 is turned off, or your library does not have it |
| `kex=X25519MLKEM768` | Your program offers the new method. Test your own server too, see below |
| `kex=X25519` or `kex=P-256` | It does not offer the new method. In an Android app, add the step above. Then look at the list above |

Use the same HTTP client as in your program. The browser on the phone brings its own TLS and says nothing about your app.

**With Conscrypt in your app,** you can see the name for a connection to your own server. With OkHttp:

```kotlin
val client = OkHttpClient.Builder().addNetworkInterceptor { chain ->
    println(Conscrypt.getGroupName(chain.connection()!!.socket() as SSLSocket))
    chain.proceed(chain.request())
}.build()
```

This works only for connections that your own Conscrypt made. On Android 17, it gives an error. Remove it after the test.

**Your server.** This needs OpenSSL 3.5 or newer:

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 < /dev/null
```

It works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`.

## Undo

Remove the line that you added, or put the old value back, and build the program again. For your own data, keep the new private keys as long as something is encrypted with them.

## Sources

Read on 23 December 2026.

- [JEP 527: hybrid key exchange for TLS 1.3](https://openjdk.org/jeps/527) and [JDK 25: notes for each update](https://www.oracle.com/java/technologies/javase/25all-relnotes.html)
- [Conscrypt: what each version brings](https://github.com/google/conscrypt/releases)
- [Android 17: the methods that its TLS offers](https://android.googlesource.com/platform/external/conscrypt/+/refs/heads/android17-release/common/src/main/java/org/conscrypt/NativeSsl.java)
- [Conscrypt: the switch for all apps, not turned on in Android 17](https://github.com/google/conscrypt/blob/master/platform/src/main/java/org/conscrypt/Platform.java)
- [Google: post quantum security on Android](https://blog.google/security/post-quantum-security-on-android/)
- [Ktor: the TLS versions of the CIO engine](https://github.com/ktorio/ktor/blob/main/ktor-network/ktor-network-tls/jvm/src/io/ktor/network/tls/TLSVersion.kt)
- [OkHttp: ConnectionSpec](https://github.com/square/okhttp/blob/master/okhttp/src/commonJvmAndroid/kotlin/okhttp3/ConnectionSpec.kt)
- [Android: keys in the Keystore, and what ML-DSA needs](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec)
- [gRPC: the TLS versions of grpc-okhttp](https://github.com/grpc/grpc-java/blob/v1.86.0/okhttp/src/main/java/io/grpc/okhttp/OkHttpChannelBuilder.java) and [Firebase: what each version brings](https://firebase.google.com/support/release-notes/android)
- [Tink: exchange data](https://developers.google.com/tink/exchange-data) and [what each version brings](https://github.com/tink-crypto/tink-java/releases)
- [Apple: the new key exchange in iOS 26 and macOS 26](https://support.apple.com/en-us/122756)

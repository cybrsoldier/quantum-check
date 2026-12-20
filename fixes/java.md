# Java: post quantum key exchange in TLS, and ML-KEM for your own data

**Needs:** JDK 27, or JDK 25 from 25.0.5 on, for the key exchange in TLS. For ML-KEM and ML-DSA in your own code, JDK 24 or newer, 21.0.13 or 17.0.21. `java -version` shows it.

## Change

**TLS.** These versions offer `X25519MLKEM768` in TLS 1.3 by themselves. Two things can turn it off, so look for them:

1. The system property `jdk.tls.namedGroups`, or a call of `SSLParameters.setNamedGroups`. Remove it, or put the new name first:

   ```text
   -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp384r1,secp256r1
   ```

2. Settings that allow only TLS 1.2, such as `SSLContext.getInstance("TLSv1.2")` or `jdk.tls.client.protocols`. The new key exchange needs TLS 1.3. Use `SSLContext.getInstance("TLS")`.

If your server stands behind nginx, Apache or a load balancer, the key exchange with visitors happens there.

**Your own code.** This makes keys and agrees on a secret with the classes in `java.security` and `javax.crypto`:

```java
KeyPair pair = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
KEM.Encapsulated sent = KEM.getInstance("ML-KEM").newEncapsulator(pair.getPublic()).encapsulate();
SecretKey same = KEM.getInstance("ML-KEM").newDecapsulator(pair.getPrivate()).decapsulate(sent.encapsulation());
```

Use it together with X25519, as TLS does, and do not invent the way to join them. Ask someone who knows cryptography to look at it. For signatures, `Signature.getInstance("ML-DSA")` is there too. See `quantum-check fix signatures`.

## Test

```sh
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 < /dev/null
```

This needs OpenSSL 3.5 or newer, and works when the answer has `Negotiated TLS1.3 group: X25519MLKEM768`. For a client, start it with `-Djavax.net.debug=ssl:handshake` and look for the group under `key_share` in the `ServerHello`.

## Undo

Remove the property or put the old value back, and start the program again.

## Sources

Read on 20 December 2026.

- [JEP 527: hybrid key exchange for TLS 1.3](https://openjdk.org/jeps/527)
- [JEP 496: ML-KEM](https://openjdk.org/jeps/496)
- [JEP 497: ML-DSA](https://openjdk.org/jeps/497)
- [JDK 25: notes for each update](https://www.oracle.com/java/technologies/javase/25all-relnotes.html)

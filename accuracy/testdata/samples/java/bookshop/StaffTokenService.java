package org.example.bookshop;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/** Tokens for the staff pages and for the printing partner. */
public class StaffTokenService {

    private static final Duration SHIFT = Duration.ofHours(9);

    private final KeyPair keys;
    private final JwtParser parser;
    private final JWTVerifier partnerVerifier;

    public StaffTokenService(byte[] partnerSecret) {
        this.keys = Jwts.SIG.ES256.keyPair().build();
        this.parser = Jwts.parser().verifyWith(keys.getPublic()).build();

        // The partner still runs its first release.
        Algorithm partnerAlgorithm = Algorithm.HMAC512(partnerSecret);
        this.partnerVerifier = JWT.require(partnerAlgorithm)
                .withIssuer("https://print.example.com")
                .acceptLeeway(30)
                .build();
    }

    public String issue(String staffId, List<String> roles) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(staffId)
                .claim("roles", roles)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(SHIFT)))
                .signWith(keys.getPrivate(), Jwts.SIG.ES256).compact();
    }

    public String staffIdOf(String token) {
        Claims claims = parser.parseSignedClaims(token).getPayload();
        return claims.getSubject();
    }

    public String printJobOf(String partnerToken) {
        return partnerVerifier.verify(partnerToken).getClaim("job").asString();
    }
}

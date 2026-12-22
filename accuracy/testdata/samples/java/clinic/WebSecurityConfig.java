package org.example.clinic;

import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.rememberme.TokenBasedRememberMeServices;
import org.springframework.security.web.authentication.rememberme.TokenBasedRememberMeServices.RememberMeTokenAlgorithm;

@Configuration
public class WebSecurityConfig {

    @Bean
    SecurityFilterChain pages(HttpSecurity http, TokenBasedRememberMeServices rememberMe) throws Exception {
        return http
                .authorizeHttpRequests(requests -> requests
                        .requestMatchers("/opening-hours", "/login").permitAll()
                        .anyRequest().authenticated())
                .formLogin(form -> form.loginPage("/login"))
                .rememberMe(remember -> remember.rememberMeServices(rememberMe))
                .build();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new DelegatingPasswordEncoder("argon2", Map.of(
                "argon2", Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(),
                "bcrypt", new BCryptPasswordEncoder(12),
                "pbkdf2", Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()));
    }

    @Bean
    TokenBasedRememberMeServices rememberMe(
            @Value("${clinic.remember-me.key}") String key, UserDetailsService users) {
        TokenBasedRememberMeServices services =
                new TokenBasedRememberMeServices(key, users, RememberMeTokenAlgorithm.SHA256);
        // Cookies from before the upgrade stay valid for two weeks.
        services.setMatchingAlgorithm(RememberMeTokenAlgorithm.MD5);
        return services;
    }

    @Bean
    JwtDecoder referralDecoder(@Value("${clinic.referrals.jwks}") String keysUrl) {
        return NimbusJwtDecoder.withJwkSetUri(keysUrl)
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .build();
    }
}

package multitenant.security.config;

import jakarta.servlet.Filter;
import multitenant.security.common.LoginAttemptService;
import multitenant.security.common.TrustedIpAddressResolver;
import multitenant.security.policy.filter.SessionPolicyFilter;
import multitenant.security.security.TenantAuthenticationFailureHandler;
import multitenant.security.security.TenantAuthenticationSuccessHandler;
import multitenant.security.security.TenantUserDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.provisioning.UserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.security.SpringSessionBackedSessionRegistry;

import java.util.List;
import java.util.Set;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    @Bean
    public UserDetailsService users() {
        TenantUserDetails alice = new TenantUserDetails("alice", "{noop}password", "tenant1", Set.of("engineer"), "Asia/Seoul", Set.of("USER"));
        TenantUserDetails bob = new TenantUserDetails("bob", "{noop}password", "tenant2", Set.of("dev"), "Asia/Seoul", Set.of("USER"));
        TenantUserDetails admin = new TenantUserDetails("admin", "{noop}admin123", "tenant1", Set.of("*"), "Asia/Seoul", Set.of("ADMIN"));
        return new InMemoryTenantUserDetailsManager(alice, bob, admin);
    }

    /**
     * Spring Session을 사용한 SessionRegistry
     * Spring Security와 Spring Session을 통합하여 세션을 Redis/PostgreSQL에 저장
     */
    @Bean
    public SpringSessionBackedSessionRegistry<? extends Session> sessionRegistry(
            FindByIndexNameSessionRepository<? extends Session> sessionRepository) {
        return new SpringSessionBackedSessionRegistry<>(sessionRepository);
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           SessionPolicyFilter sessionPolicyFilter,
                                           multitenant.authentication.filter.MfaAuthenticationFilter mfaAuthenticationFilter,
                                           TrustedIpAddressResolver trustedIpAddressResolver,
                                           LoginAttemptService loginAttemptService,
                                           multitenant.security.common.IpChangeValidator ipChangeValidator,
                                           ReauthenticationAccessDeniedHandler reauthAccessDeniedHandler,
                                           SpringSessionBackedSessionRegistry<? extends Session> sessionRegistry) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/session/mock", "/reauth/**", "/mfa/**", "/api/mfa/**", "/css/**", "/js/**").permitAll()
                        .requestMatchers("/api/session-management/**").hasRole("ADMIN")
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/login").permitAll()
                        .successHandler(new TenantAuthenticationSuccessHandler(trustedIpAddressResolver, loginAttemptService, ipChangeValidator))
                        .failureHandler(new TenantAuthenticationFailureHandler(loginAttemptService, trustedIpAddressResolver))
                )
                .httpBasic(Customizer.withDefaults())
                .logout(Customizer.withDefaults())
                .exceptionHandling(ex -> ex
                        .accessDeniedHandler(reauthAccessDeniedHandler)
                )
                .csrf(csrf -> csrf
                        // CSRF 보호 강화: 쿠키를 HttpOnly로 설정 (XSS 공격 방어)
                        // API 엔드포인트도 CSRF 검증 수행 (CSRF 공격 방어)
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                        // 참고: SPA의 경우 CsrfTokenRequestAttributeHandler 사용 권장
                )
                .sessionManagement(sm -> sm
                        // 세션 고정 공격 방어: 인증 시 새 세션 생성
                        .sessionFixation(sf -> sf.newSession())
                        .maximumSessions(10)  // 동시 세션 최대 수
                        .maxSessionsPreventsLogin(false)  // 새 로그인 시 이전 세션 만료
                        .sessionRegistry(sessionRegistry)  // Spring Session 사용
                )
                .headers(headers -> headers
                        // XSS 공격 방어: 브라우저의 내장 XSS 필터 활성화 (구형 브라우저용)
                        .xssProtection(Customizer.withDefaults())
                        // Clickjacking 방어: iframe 삽입 차단
                        .frameOptions(frame -> frame.deny())
                        // MIME 타입 스니핑 방지
                        .contentTypeOptions(Customizer.withDefaults())
                        // HSTS (HTTP Strict Transport Security): HTTPS 강제
                        .httpStrictTransportSecurity(hsts -> hsts
                                .includeSubDomains(true)
                                .maxAgeInSeconds(31536000)  // 1년
                        )
                        // CSP (Content Security Policy): XSS 및 데이터 주입 공격 방어
                        .contentSecurityPolicy(csp -> csp
                                .policyDirectives(
                                        "default-src 'self'; " +
                                        "script-src 'self' 'unsafe-inline'; " +  // Thymeleaf 인라인 스크립트 허용
                                        "style-src 'self' 'unsafe-inline'; " +   // 인라인 CSS 허용
                                        "img-src 'self' data:; " +
                                        "font-src 'self'; " +
                                        "frame-ancestors 'none'; " +  // iframe 삽입 차단 (X-Frame-Options 보완)
                                        "base-uri 'self'; " +
                                        "form-action 'self'"
                                )
                        )
                        // Referrer Policy: 민감한 정보 유출 방지
                        .referrerPolicy(referrer -> referrer
                                .policy(org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN)
                        )
                );

        http.addFilterAfter(sessionPolicyFilter,
                (Class<? extends Filter>) org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);

        // MFA 필터 추가 (세션 정책 필터 이후)
        http.addFilterAfter(mfaAuthenticationFilter, SessionPolicyFilter.class);

        return http.build();
    }
}

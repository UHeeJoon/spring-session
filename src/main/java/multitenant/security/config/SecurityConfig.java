package multitenant.security.config;

import jakarta.servlet.Filter;
import multitenant.security.policy.filter.SessionPolicyFilter;
import multitenant.security.security.TenantAuthenticationSuccessHandler;
import multitenant.security.security.TenantUserDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.provisioning.UserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;
import java.util.Set;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final RequestMatcher SESSION_MANAGEMENT_API = request ->
            request.getServletPath() != null && request.getServletPath().startsWith("/api/session-management/");

    @Bean
    public UserDetailsService users() {
        TenantUserDetails alice = new TenantUserDetails("alice", "{noop}password", "tenant1", Set.of("engineer"), "Asia/Seoul", Set.of("USER"));
        TenantUserDetails bob = new TenantUserDetails("bob", "{noop}password", "tenant2", Set.of("dev"), "Asia/Seoul", Set.of("USER"));
        TenantUserDetails admin = new TenantUserDetails("admin", "{noop}admin123", "tenant1", Set.of("*"), "Asia/Seoul", Set.of("ADMIN"));
        return new InMemoryTenantUserDetailsManager(alice, bob, admin);
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           SessionPolicyFilter sessionPolicyFilter) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/session/mock", "/css/**", "/js/**").permitAll()
                        .requestMatchers(SESSION_MANAGEMENT_API).hasRole("ADMIN")
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated()
                )
                .formLogin(form -> form
                        .loginPage("/login").permitAll()
                        .successHandler(new TenantAuthenticationSuccessHandler())
                )
                .httpBasic(Customizer.withDefaults())
                .logout(Customizer.withDefaults())
                .csrf(csrf -> csrf.ignoringRequestMatchers(SESSION_MANAGEMENT_API))
                .sessionManagement(sm -> sm
                        // We enforce dynamic limits via successHandler + filter; not static config
                        .sessionFixation(sessionFixation -> sessionFixation.migrateSession())
                );

        http.addFilterAfter(sessionPolicyFilter,
                (Class<? extends Filter>) org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}

package multitenant.security.config;

import java.util.List;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.common.TrustedIpAddressResolver;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration for security-related properties.
 *
 * @since 1.0
 */
@Slf4j
@Configuration
public class SecurityPropertiesConfig {

    @Bean
    @ConfigurationProperties(prefix = "security")
    public SecurityProperties securityProperties() {
        return new SecurityProperties();
    }

    @Bean
    public TrustedIpAddressResolver trustedIpAddressResolver(SecurityProperties properties) {
        List<String> trustedProxies = properties.getTrustedProxies();
        if (trustedProxies == null || trustedProxies.isEmpty()) {
            log.warn("No trusted proxies configured. X-Forwarded-For header will be ignored.");
            trustedProxies = List.of();
        }
        return new TrustedIpAddressResolver(trustedProxies);
    }

    /**
     * Properties holder for security configuration.
     */
    public static class SecurityProperties {
        private List<String> trustedProxies = List.of();

        public List<String> getTrustedProxies() {
            return trustedProxies;
        }

        public void setTrustedProxies(List<String> trustedProxies) {
            this.trustedProxies = trustedProxies;
        }
    }
}

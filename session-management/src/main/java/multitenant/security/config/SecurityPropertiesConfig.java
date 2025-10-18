package multitenant.security.config;

import java.util.List;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.common.TrustedIpAddressResolver;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Configuration for security-related properties.
 *
 * @since 1.0
 */
@Slf4j
@Configuration
@EnableConfigurationProperties(SecurityProperties.class)
public class SecurityPropertiesConfig {

    @Bean
    public TrustedIpAddressResolver trustedIpAddressResolver(SecurityProperties properties) {
        List<String> trustedProxies = properties.trustedProxies();
        if (trustedProxies == null || trustedProxies.isEmpty()) {
            log.warn("No trusted proxies configured. X-Forwarded-For header will be ignored.");
            trustedProxies = List.of();
        }
        return new TrustedIpAddressResolver(trustedProxies);
    }
}

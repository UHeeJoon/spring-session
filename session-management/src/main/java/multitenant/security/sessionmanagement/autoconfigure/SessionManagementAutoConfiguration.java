package multitenant.security.sessionmanagement.autoconfigure;

import multitenant.security.config.CacheConfig;
import multitenant.security.config.MultiTenantSessionConfig;
import multitenant.security.config.TimeConfig;
import multitenant.security.securitylevel.config.SecurityLevelProperties;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration(proxyBeanMethods = false)
@Import({TimeConfig.class, CacheConfig.class, MultiTenantSessionConfig.class,
    SessionManagementOpenApiConfiguration.class})
@EnableConfigurationProperties(SecurityLevelProperties.class)
@EnableScheduling
@ComponentScan(basePackages = {
    "multitenant.security.policy",
    "multitenant.security.securitylevel",
    "multitenant.security.session",
    "multitenant.security.common",
    "multitenant.security.ratelimit"
})
public class SessionManagementAutoConfiguration {
}

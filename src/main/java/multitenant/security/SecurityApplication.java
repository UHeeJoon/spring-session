package multitenant.security;

import multitenant.security.securitylevel.config.SecurityLevelProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication(scanBasePackages = "multitenant")
@EnableConfigurationProperties(SecurityLevelProperties.class)
@EntityScan(basePackages = {"multitenant.security", "multitenant.authentication"})
@EnableJpaRepositories(basePackages = {"multitenant.security", "multitenant.authentication"})
public class SecurityApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityApplication.class, args);
    }
}

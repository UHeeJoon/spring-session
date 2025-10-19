package multitenant.authentication.config;

import multitenant.authentication.application.magiclink.MagicLinkService;
import multitenant.authentication.application.passkey.PasskeyService;
import multitenant.authentication.application.totp.QrCodeService;
import multitenant.authentication.application.totp.TotpService;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;

/**
 * Authentication Management 자동 구성
 *
 * <p>Spring Boot 애플리케이션에서 자동으로 인증 관리 기능을 활성화합니다.</p>
 *
 * @since Phase 2
 */
@AutoConfiguration
@ComponentScan(basePackages = "multitenant.authentication")
public class AuthenticationManagementAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public TotpService totpService() {
        return new TotpService();
    }

    @Bean
    @ConditionalOnMissingBean
    public QrCodeService qrCodeService() {
        return new QrCodeService();
    }

    @Bean
    @ConditionalOnMissingBean
    public PasskeyService passkeyService() {
        return new PasskeyService();
    }

    @Bean
    @ConditionalOnMissingBean
    public MagicLinkService magicLinkService() {
        return new MagicLinkService();
    }
}

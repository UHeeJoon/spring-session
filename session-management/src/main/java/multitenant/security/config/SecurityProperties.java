package multitenant.security.config;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * 보안 설정 프로퍼티.
 *
 * <p>Record를 사용하여 불변성을 보장하고 생성자 기반 의존성 주입을 활용합니다.</p>
 *
 * <h3>사용 예시</h3>
 * <pre>{@code
 * @Configuration
 * @EnableConfigurationProperties(SecurityProperties.class)
 * public class SecurityConfig {
 *     private final SecurityProperties securityProperties;
 *
 *     public SecurityConfig(SecurityProperties securityProperties) {
 *         this.securityProperties = securityProperties;
 *     }
 * }
 * }</pre>
 *
 * @param trustedProxies 신뢰된 프록시 CIDR 목록
 * @param session 세션 관련 설정
 * @param csrf CSRF 관련 설정
 * @since Phase 2.5
 */
@ConfigurationProperties(prefix = "security")
@Validated
public record SecurityProperties(
    @NotEmpty(message = "최소 하나의 신뢰된 프록시가 필요합니다")
    List<String> trustedProxies,

    @NotNull
    SessionConfig session,

    @NotNull
    CsrfConfig csrf,

    @NotNull
    IpChangeDetectionConfig ipChangeDetection
) {

    /**
     * 세션 보안 설정.
     *
     * @param maxInactiveInterval 최대 유휴 시간 (기본값: 30분)
     * @param cookieName 세션 쿠키 이름
     * @param secure HTTPS only 여부
     * @param sameSite SameSite 정책
     */
    public record SessionConfig(
        @NotNull
        Duration maxInactiveInterval,

        @NotEmpty
        String cookieName,

        boolean secure,

        @NotEmpty
        String sameSite
    ) {
        public SessionConfig {
            // Record compact constructor로 validation 수행
            if (maxInactiveInterval.isNegative() || maxInactiveInterval.isZero()) {
                throw new IllegalArgumentException("maxInactiveInterval은 양수여야 합니다");
            }
            if (!List.of("strict", "lax", "none").contains(sameSite.toLowerCase())) {
                throw new IllegalArgumentException("sameSite는 strict, lax, none 중 하나여야 합니다");
            }
        }
    }

    /**
     * CSRF 보호 설정.
     *
     * @param tokenName CSRF 토큰 쿠키 이름
     * @param headerName CSRF 헤더 이름
     * @param parameterName CSRF 파라미터 이름
     */
    public record CsrfConfig(
        @NotEmpty
        String tokenName,

        @NotEmpty
        String headerName,

        @NotEmpty
        String parameterName
    ) {}

    /**
     * IP 변경 감지 설정.
     *
     * @param enabled IP 변경 감지 활성화 여부
     * @param blockOnChange IP 변경 시 즉시 세션 무효화 여부
     * @param requireReauthOnChange IP 변경 시 재인증 요구 여부 (blockOnChange가 false일 때만 유효)
     * @param trustedCidrs 신뢰할 수 있는 IP 대역 (CIDR) - 이 범위 내에서 IP 변경은 허용
     * @param gracePeriodAfterLogin 로그인 직후 IP 변경 유예 기간
     */
    public record IpChangeDetectionConfig(
        boolean enabled,
        boolean blockOnChange,
        boolean requireReauthOnChange,
        @NotNull
        List<String> trustedCidrs,
        @NotNull
        Duration gracePeriodAfterLogin
    ) {
        public IpChangeDetectionConfig {
            if (gracePeriodAfterLogin.isNegative()) {
                throw new IllegalArgumentException("gracePeriodAfterLogin은 양수 또는 0이어야 합니다");
            }
        }
    }
}

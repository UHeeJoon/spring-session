package multitenant.authentication.application.magiclink;

import java.time.Instant;

/**
 * Magic Link 토큰 정보
 *
 * @param token JWT 토큰
 * @param verificationCode 이메일에 표시될 검증 코드 (6자리)
 * @param expiresAt 만료 시각
 */
public record MagicLinkToken(
        String token,
        String verificationCode,
        Instant expiresAt
) {
}

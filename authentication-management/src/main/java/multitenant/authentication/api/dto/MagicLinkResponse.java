package multitenant.authentication.api.dto;

import java.time.Instant;

/**
 * Magic Link 생성 응답
 */
public record MagicLinkResponse(
        String token,
        String magicLinkUrl,
        String verificationCode,
        Instant expiresAt
) {
}

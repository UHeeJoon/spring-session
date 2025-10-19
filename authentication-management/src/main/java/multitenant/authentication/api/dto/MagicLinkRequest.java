package multitenant.authentication.api.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

/**
 * Magic Link 생성 요청
 */
public record MagicLinkRequest(
        @NotBlank String tenantId,
        @NotBlank String userId,
        @Email @NotBlank String email,
        @NotBlank String purpose
) {
}

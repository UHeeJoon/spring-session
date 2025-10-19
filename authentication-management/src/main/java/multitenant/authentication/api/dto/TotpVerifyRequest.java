package multitenant.authentication.api.dto;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;

/**
 * TOTP 검증 요청
 */
public record TotpVerifyRequest(
        @NotBlank String tenantId,
        @NotBlank String userId,
        @Min(100000) @Max(99999999) int code
) {
}

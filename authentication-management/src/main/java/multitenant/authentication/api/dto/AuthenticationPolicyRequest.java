package multitenant.authentication.api.dto;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.security.securitylevel.SecurityLevel;

/**
 * 인증 정책 생성/수정 요청
 *
 * @since Phase 3.2
 */
public record AuthenticationPolicyRequest(
        @NotBlank String name,
        String description,
        @NotNull @Min(0) Integer policyOrder,
        @NotNull AuthenticationTrigger triggerType,
        SecurityLevel requiredSecurityLevel,
        @NotBlank String authenticationRequirements,
        @NotNull Long actorId
) {
}

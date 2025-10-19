package multitenant.authentication.api.dto;

import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.PolicyStatus;
import multitenant.security.securitylevel.SecurityLevel;

import java.time.Instant;

/**
 * 인증 정책 응답
 *
 * @since Phase 3.2
 */
public record AuthenticationPolicyResponse(
        Long id,
        String name,
        String description,
        Integer policyOrder,
        PolicyStatus status,
        AuthenticationTrigger triggerType,
        SecurityLevel requiredSecurityLevel,
        String authenticationRequirements,
        Instant createdAt,
        Long createdBy,
        Instant updatedAt,
        Long updatedBy
) {
    /**
     * Entity로부터 Response 생성
     */
    public static AuthenticationPolicyResponse from(AuthenticationPolicy policy) {
        return new AuthenticationPolicyResponse(
                policy.getId(),
                policy.getName(),
                policy.getDescription(),
                policy.getPolicyOrder(),
                policy.getStatus(),
                policy.getTriggerType(),
                policy.getRequiredSecurityLevel(),
                policy.getAuthenticationRequirements(),
                policy.getCreatedAt(),
                policy.getCreatedBy(),
                policy.getUpdatedAt(),
                policy.getUpdatedBy()
        );
    }
}

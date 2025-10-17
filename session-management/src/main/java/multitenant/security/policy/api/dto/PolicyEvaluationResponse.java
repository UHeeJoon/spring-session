package multitenant.security.policy.api.dto;

import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.domain.PolicyEffect;

public record PolicyEvaluationResponse(
    boolean allowed,
    Long policyId,
    Long ruleId,
    PolicyEffect effect
) {

  public static PolicyEvaluationResponse from(PolicyEvaluationResult result) {
    if (result == null) {
      return new PolicyEvaluationResponse(true, null, null, null);
    }
    return new PolicyEvaluationResponse(
        result.allowed(),
        result.policyId(),
        result.ruleId(),
        result.effect()
    );
  }
}

package multitenant.security.policy.application;

import java.io.Serializable;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;

public record PolicyEvaluationResult(
    boolean allowed,
    Long policyId,
    Long ruleId,
    PolicyEffect effect
) implements Serializable {

  public static PolicyEvaluationResult allow(SessionPolicy policy, SessionPolicyRule rule) {
    return new PolicyEvaluationResult(true,
        policy == null ? null : policy.id(),
        rule == null ? null : rule.id(),
        rule == null ? null : rule.effect());
  }

  public static PolicyEvaluationResult deny(SessionPolicy policy, SessionPolicyRule rule) {
    return new PolicyEvaluationResult(false,
        policy == null ? null : policy.id(),
        rule == null ? null : rule.id(),
        rule == null ? null : rule.effect());
  }

  public static PolicyEvaluationResult allowDefault() {
    return new PolicyEvaluationResult(true, null, null, null);
  }
}

package multitenant.security.policy.application;

import java.io.Serializable;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.SessionLimitSettings;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;

public record PolicyEvaluationResult(
    boolean allowed,
    Long policyId,
    Long ruleId,
    PolicyEffect effect,
    SessionLimitSettings sessionLimits
) implements Serializable {

  public static PolicyEvaluationResult allow(SessionPolicy policy, SessionPolicyRule rule,
      SessionLimitSettings limits) {
    return new PolicyEvaluationResult(true,
        policy == null ? null : policy.id(),
        rule == null ? null : rule.id(),
        rule == null ? null : rule.effect(),
        limits);
  }

  public static PolicyEvaluationResult deny(SessionPolicy policy, SessionPolicyRule rule,
      SessionLimitSettings limits) {
    return new PolicyEvaluationResult(false,
        policy == null ? null : policy.id(),
        rule == null ? null : rule.id(),
        rule == null ? null : rule.effect(),
        limits);
  }

  public static PolicyEvaluationResult allowDefault(SessionLimitSettings limits) {
    return new PolicyEvaluationResult(true, null, null, null, limits);
  }

  public static PolicyEvaluationResult allowDefault() {
    return allowDefault(null);
  }
}

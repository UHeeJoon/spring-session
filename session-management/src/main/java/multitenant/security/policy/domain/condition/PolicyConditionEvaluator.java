package multitenant.security.policy.domain.condition;

import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.SessionPolicyRule;

public interface PolicyConditionEvaluator {

  boolean supports(PolicyConditionType conditionType);

  boolean matches(SessionPolicyRule rule, PolicyEvaluationContext context);
}

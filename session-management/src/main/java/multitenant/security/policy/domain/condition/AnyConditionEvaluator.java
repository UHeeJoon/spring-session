package multitenant.security.policy.domain.condition;

import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.SessionPolicyRule;
import org.springframework.stereotype.Component;

@Component
public class AnyConditionEvaluator implements PolicyConditionEvaluator {

  @Override
  public boolean supports(PolicyConditionType conditionType) {
    return conditionType == PolicyConditionType.ANY;
  }

  @Override
  public boolean matches(SessionPolicyRule rule, PolicyEvaluationContext context) {
    return true;
  }
}

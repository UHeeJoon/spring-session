package multitenant.security.policy.application.admin;

import java.io.Serializable;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.domain.PolicyEffect;

public record PolicyTestOutcome(
    PolicyEvaluationContext context,
    PolicyEvaluationResult result
) implements Serializable {

  public String verdict() {
    return result.allowed() ? "허용" : "차단";
  }

  public String effectLabel() {
    PolicyEffect effect = result.effect();
    if (effect == null) {
      return "(기본 허용)";
    }
    return effect == PolicyEffect.ALLOW ? "ALLOW" : "DENY";
  }
}

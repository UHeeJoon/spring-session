package multitenant.security.policy.application.admin;

import multitenant.security.policy.domain.PolicyScopeRole;
import multitenant.security.policy.domain.PolicyScopeType;
import org.springframework.util.StringUtils;

public record SessionPolicyScopeCommand(
    PolicyScopeType scopeType,
    String scopeValue,
    PolicyScopeRole scopeRole
) {

  public String normalizedValue() {
    return StringUtils.hasText(scopeValue) ? scopeValue.trim() : null;
  }
}

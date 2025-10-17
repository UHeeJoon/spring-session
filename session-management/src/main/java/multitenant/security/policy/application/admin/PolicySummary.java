package multitenant.security.policy.application.admin;

import java.util.List;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.SessionPolicyRule;

public record PolicySummary(
    Long id,
    String name,
    int order,
    PolicyStatus status,
    boolean defaultPolicy,
    List<String> tenantIncludes,
    List<String> tenantExcludes,
    List<String> groupIncludes,
    List<String> groupExcludes,
    List<String> userIncludes,
    List<String> userExcludes,
    List<PolicySummaryRule> rules
) {

  public record PolicySummaryRule(
      Long id,
      int order,
      String conditionType,
      String conditionValue,
      String effect,
      PolicyStatus status,
      Integer maxSessions,
      Integer idleTimeoutMinutes,
      Integer maxLifetimeMinutes
  ) {
    public static PolicySummaryRule from(SessionPolicyRule rule) {
      return new PolicySummaryRule(
          rule.id(),
          rule.order(),
          rule.conditionType().name(),
          rule.conditionValue(),
          rule.effect().name(),
          rule.status(),
          rule.sessionMaxSessions() == 0 ? null : rule.sessionMaxSessions(),
          rule.sessionIdleTimeoutMinutes(),
          rule.sessionMaxLifetimeMinutes()
      );
    }
  }
}

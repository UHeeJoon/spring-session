package multitenant.security.policy.api.dto;

import java.util.List;
import multitenant.security.policy.application.admin.PolicySummary;
import multitenant.security.policy.application.admin.PolicySummary.PolicySummaryRule;
import multitenant.security.policy.domain.PolicyStatus;

public record PolicySummaryResponse(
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
    List<PolicySummaryRuleResponse> rules
) {

  public static PolicySummaryResponse from(PolicySummary summary) {
    return new PolicySummaryResponse(
        summary.id(),
        summary.name(),
        summary.order(),
        summary.status(),
        summary.defaultPolicy(),
        summary.tenantIncludes(),
        summary.tenantExcludes(),
        summary.groupIncludes(),
        summary.groupExcludes(),
        summary.userIncludes(),
        summary.userExcludes(),
        summary.rules().stream().map(PolicySummaryRuleResponse::from).toList()
    );
  }

  public record PolicySummaryRuleResponse(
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
    public static PolicySummaryRuleResponse from(PolicySummaryRule rule) {
      return new PolicySummaryRuleResponse(
          rule.id(),
          rule.order(),
          rule.conditionType(),
          rule.conditionValue(),
          rule.effect(),
          rule.status(),
          rule.maxSessions(),
          rule.idleTimeoutMinutes(),
          rule.maxLifetimeMinutes()
      );
    }
  }
}

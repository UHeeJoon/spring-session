package multitenant.security.policy.api.dto;

import java.time.Instant;
import java.util.List;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.SessionPolicyScope;

public record SessionPolicyResponse(
    Long id,
    String name,
    String description,
    int order,
    PolicyStatus status,
    boolean defaultPolicy,
    Instant createdAt,
    Instant updatedAt,
    List<AssignmentResponse> assignments,
    List<RuleResponse> rules
) {

  public static SessionPolicyResponse from(SessionPolicy policy) {
    return new SessionPolicyResponse(
        policy.id(),
        policy.name(),
        policy.description(),
        policy.order(),
        policy.status(),
        policy.defaultPolicy(),
        policy.createdAt(),
        policy.updatedAt(),
        policy.assignments().stream().map(AssignmentResponse::from).toList(),
        policy.rules().stream().map(RuleResponse::from).toList()
    );
  }

  public record AssignmentResponse(
      Long id,
      PolicyScopeType scopeType,
      String scopeValue,
      boolean excluded,
      Instant createdAt,
      Instant updatedAt
  ) {
    public static AssignmentResponse from(SessionPolicyScope assignment) {
      return new AssignmentResponse(
          assignment.id(),
          assignment.scopeType(),
          assignment.scopeValue(),
          assignment.excluded(),
          assignment.createdAt(),
          assignment.updatedAt()
      );
    }
  }

  public record RuleResponse(
      Long id,
      String name,
      int order,
      PolicyStatus status,
      String conditionType,
      String conditionValue,
      String effect,
      Integer sessionMaxLifetimeMinutes,
      Integer sessionIdleTimeoutMinutes,
      Integer sessionMaxSessions,
      boolean persistentCookie,
      String mfaRequired,
      String mfaFrequency,
      Integer mfaLifetimeMinutes,
      Instant createdAt,
      Instant updatedAt,
      List<RuleExclusionResponse> exclusions
  ) {
    public static RuleResponse from(SessionPolicyRule rule) {
      return new RuleResponse(
          rule.id(),
          rule.name(),
          rule.order(),
          rule.status(),
          rule.conditionType().name(),
          rule.conditionValue(),
          rule.effect() == null ? "ALLOW" : rule.effect().name(),
          rule.sessionMaxLifetimeMinutes(),
          rule.sessionIdleTimeoutMinutes(),
          rule.sessionMaxSessions() == 0 ? null : rule.sessionMaxSessions(),
          rule.persistentCookie(),
          rule.mfaRequired(),
          rule.mfaFrequency(),
          rule.mfaLifetimeMinutes(),
          rule.createdAt(),
          rule.updatedAt(),
          rule.exclusions().stream().map(RuleExclusionResponse::from).toList()
      );
    }
  }

  public record RuleExclusionResponse(
      Long id,
      PolicyScopeType scopeType,
      String scopeValue,
      Instant createdAt
  ) {
    public static RuleExclusionResponse from(SessionPolicyScope exclusion) {
      return new RuleExclusionResponse(
          exclusion.id(),
          exclusion.scopeType(),
          exclusion.scopeValue(),
          exclusion.createdAt()
      );
    }
  }
}

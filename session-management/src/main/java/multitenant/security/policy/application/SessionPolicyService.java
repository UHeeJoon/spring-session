package multitenant.security.policy.application;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyAssignment;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.condition.PolicyConditionEvaluator;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import org.springframework.stereotype.Service;

@Service
public class SessionPolicyService {

  private final SessionPolicyRepository sessionPolicyRepository;
  private final Map<PolicyConditionType, PolicyConditionEvaluator> evaluatorByType;

  public SessionPolicyService(SessionPolicyRepository sessionPolicyRepository,
      List<PolicyConditionEvaluator> evaluators) {
    this.sessionPolicyRepository = sessionPolicyRepository;
    this.evaluatorByType = new EnumMap<>(PolicyConditionType.class);
    evaluators.forEach(evaluator -> evaluatorByType.putIfAbsent(evaluatorSupports(evaluator), evaluator));
  }

  public PolicyEvaluationResult evaluate(PolicyEvaluationContext context) {
    if (!hasTenantContext(context)) {
      return PolicyEvaluationResult.allowDefault();
    }

    List<SessionPolicy> policies = sessionPolicyRepository.findAllActive();
    for (SessionPolicy policy : policies) {
      if (!policy.isActive() || !appliesToContext(policy, context)) {
        continue;
      }
      for (SessionPolicyRule rule : policy.rules()) {
        if (!rule.isActive() || rule.isExcludedFor(context.userId())) {
          continue;
        }
        PolicyConditionEvaluator evaluator = evaluatorByType.get(rule.conditionType());
        if (evaluator == null || !evaluator.matches(rule, context)) {
          continue;
        }
        return switch (rule.effect()) {
          case DENY -> PolicyEvaluationResult.deny(policy, rule);
          case ALLOW -> PolicyEvaluationResult.allow(policy, rule);
        };
      }
    }
    return PolicyEvaluationResult.allowDefault();
  }

  private boolean hasTenantContext(PolicyEvaluationContext context) {
    return context.tenantId() != null && !context.tenantId().isBlank();
  }

  private PolicyConditionType evaluatorSupports(PolicyConditionEvaluator evaluator) {
    for (PolicyConditionType type : PolicyConditionType.values()) {
      if (evaluator.supports(type)) {
        return type;
      }
    }
    throw new IllegalArgumentException("No supported type for evaluator " + evaluator.getClass());
  }

  private boolean appliesToContext(SessionPolicy policy, PolicyEvaluationContext context) {
    List<SessionPolicyAssignment> assignments = policy.assignments();
    if (assignments.isEmpty()) {
      return policy.defaultPolicy();
    }

    Map<Boolean, List<SessionPolicyAssignment>> partitioned = assignments.stream()
        .collect(Collectors.partitioningBy(SessionPolicyAssignment::excluded));
    List<SessionPolicyAssignment> includes = partitioned.getOrDefault(Boolean.FALSE, List.of());
    List<SessionPolicyAssignment> excludes = partitioned.getOrDefault(Boolean.TRUE, List.of());

    if (matchesAny(excludes, context)) {
      return false;
    }

    if (includes.isEmpty()) {
      return policy.defaultPolicy();
    }

    Map<PolicyScopeType, List<SessionPolicyAssignment>> includesByType = includes.stream()
        .collect(Collectors.groupingBy(SessionPolicyAssignment::scopeType));

    // Tenant assignments are mandatory if provided (our UI always adds one)
    if (!matchesIncludesForType(includesByType.get(PolicyScopeType.TENANT),
        context.tenantId(), context.userId(), context.groupIds())) {
      return false;
    }

    if (!matchesIncludesForType(includesByType.get(PolicyScopeType.USER),
        context.tenantId(), context.userId(), context.groupIds())) {
      return false;
    }

    if (!matchesIncludesForType(includesByType.get(PolicyScopeType.GROUP),
        context.tenantId(), context.userId(), context.groupIds())) {
      return false;
    }

    return true;
  }

  private boolean matchesAssignment(SessionPolicyAssignment assignment,
      PolicyEvaluationContext context) {
    return assignment.matches(
        context.tenantId(),
        context.userId(),
        context.groupIds()
    );
  }

  private boolean matchesAny(List<SessionPolicyAssignment> assignments,
      PolicyEvaluationContext context) {
    return assignments != null && assignments.stream()
        .anyMatch(assignment -> matchesAssignment(assignment, context));
  }

  private boolean matchesIncludesForType(List<SessionPolicyAssignment> assignments,
      String tenantId, String userId, Set<String> groupIds) {
    if (assignments == null || assignments.isEmpty()) {
      return true;
    }
    for (SessionPolicyAssignment assignment : assignments) {
      if (assignment.matches(tenantId, userId, groupIds)) {
        return true;
      }
    }
    return false;
  }
}

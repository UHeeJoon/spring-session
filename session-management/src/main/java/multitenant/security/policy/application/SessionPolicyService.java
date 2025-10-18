package multitenant.security.policy.application;

import java.time.Duration;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyScope;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.SessionLimitSettings;
import multitenant.security.policy.domain.condition.PolicyConditionEvaluator;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import org.springframework.stereotype.Service;

/**
 * 세션 정책 평가 서비스.
 *
 * <p>정책 조회는 {@link PolicyCacheService}를 통해 수행됩니다.
 * self-invocation 문제를 방지하기 위해 캐싱 로직을 별도 서비스로 분리했습니다.</p>
 *
 * @see PolicyCacheService
 */
@Slf4j
@Service
public class SessionPolicyService {

  private final PolicyCacheService policyCacheService;
  private final Map<PolicyConditionType, PolicyConditionEvaluator> evaluatorByType;
  private static final SessionLimitSettings DEFAULT_LIMIT =
      new SessionLimitSettings(0, Duration.ofMinutes(30), Duration.ZERO);

  public SessionPolicyService(PolicyCacheService policyCacheService,
      List<PolicyConditionEvaluator> evaluators) {
    this.policyCacheService = policyCacheService;
    this.evaluatorByType = new EnumMap<>(PolicyConditionType.class);
    evaluators.forEach(evaluator -> evaluatorByType.putIfAbsent(evaluatorSupports(evaluator), evaluator));
  }

  public PolicyEvaluationResult evaluate(PolicyEvaluationContext context) {
    if (!hasTenantContext(context)) {
      return PolicyEvaluationResult.allowDefault(DEFAULT_LIMIT);
    }

    // PolicyCacheService를 통해 캐시된 정책 조회 (self-invocation 문제 해결)
    List<SessionPolicy> policies = policyCacheService.getAllActivePolicies();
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
        SessionLimitSettings limits = limitsFrom(rule);
        return switch (rule.effect()) {
          case DENY -> PolicyEvaluationResult.deny(policy, rule, limits);
          case ALLOW -> PolicyEvaluationResult.allow(policy, rule, limits);
        };
      }
    }
    return PolicyEvaluationResult.allowDefault(DEFAULT_LIMIT);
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
    List<SessionPolicyScope> assignments = policy.assignments();
    if (assignments.isEmpty()) {
      return policy.defaultPolicy();
    }

    Map<Boolean, List<SessionPolicyScope>> partitioned = assignments.stream()
        .collect(Collectors.partitioningBy(SessionPolicyScope::excluded));
    List<SessionPolicyScope> includes = partitioned.getOrDefault(Boolean.FALSE, List.of());
    List<SessionPolicyScope> excludes = partitioned.getOrDefault(Boolean.TRUE, List.of());

    if (matchesAny(excludes, context)) {
      return false;
    }

    if (includes.isEmpty()) {
      return policy.defaultPolicy();
    }

    Map<PolicyScopeType, List<SessionPolicyScope>> includesByType = includes.stream()
        .collect(Collectors.groupingBy(SessionPolicyScope::scopeType));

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

  private boolean matchesAssignment(SessionPolicyScope assignment,
      PolicyEvaluationContext context) {
    return assignment.matches(
        context.tenantId(),
        context.userId(),
        context.groupIds()
    );
  }

  private boolean matchesAny(List<SessionPolicyScope> assignments,
      PolicyEvaluationContext context) {
    return assignments != null && assignments.stream()
        .anyMatch(assignment -> matchesAssignment(assignment, context));
  }

  private boolean matchesIncludesForType(List<SessionPolicyScope> assignments,
      String tenantId, String userId, Set<String> groupIds) {
    if (assignments == null || assignments.isEmpty()) {
      return true;
    }
    for (SessionPolicyScope assignment : assignments) {
      if (assignment.matches(tenantId, userId, groupIds)) {
        return true;
      }
    }
    return false;
  }

  private SessionLimitSettings limitsFrom(SessionPolicyRule rule) {
    if (rule == null) {
      return DEFAULT_LIMIT;
    }
    Integer ruleIdleMinutes = rule.sessionIdleTimeoutMinutes();
    Integer ruleLifetimeMinutes = rule.sessionMaxLifetimeMinutes();
    int ruleMaxSessions = rule.sessionMaxSessions();

    boolean usesDefault = (ruleMaxSessions <= 0)
        && ruleIdleMinutes == null
        && ruleLifetimeMinutes == null;
    if (usesDefault) {
      return DEFAULT_LIMIT;
    }

    Duration idle = minutesToDuration(ruleIdleMinutes);
    Duration lifetime = minutesToDuration(ruleLifetimeMinutes);
    return new SessionLimitSettings(ruleMaxSessions, idle, lifetime);
  }

  private Duration minutesToDuration(Integer minutes) {
    if (minutes == null || minutes <= 0) {
      return Duration.ZERO;
    }
    return Duration.ofMinutes(minutes);
  }
}

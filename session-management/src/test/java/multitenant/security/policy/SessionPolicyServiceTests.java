package multitenant.security.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.List;
import java.util.Set;
import multitenant.security.policy.application.PolicyCacheService;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.application.SessionPolicyService;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.SessionPolicyScope;
import multitenant.security.policy.domain.condition.IpRangeConditionEvaluator;
import multitenant.security.policy.domain.condition.LocationConditionEvaluator;
import multitenant.security.policy.domain.condition.PolicyConditionEvaluator;
import multitenant.security.policy.domain.condition.TimeWindowConditionEvaluator;
import multitenant.security.policy.domain.condition.AnyConditionEvaluator;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class SessionPolicyServiceTests {

  @Mock
  private PolicyCacheService sessionPolicyRepository;

  private SessionPolicyService sessionPolicyService;

  private final ObjectMapper objectMapper = new ObjectMapper();
  private long nextId = 1L;

  @BeforeEach
  void setUp() {
    List<PolicyConditionEvaluator> evaluators = List.of(
        new AnyConditionEvaluator(),
        new TimeWindowConditionEvaluator(objectMapper),
        new IpRangeConditionEvaluator(objectMapper),
        new LocationConditionEvaluator(objectMapper)
    );
    sessionPolicyService = new SessionPolicyService(sessionPolicyRepository, evaluators);
  }

  @Test
  void denyWhenAnyConditionMatches() {
    SessionPolicy policy = tenantPolicy("tenant1",
        rule("deny-any", PolicyEffect.DENY, PolicyConditionType.ANY, "{}"));
    given(sessionPolicyRepository.getAllActivePolicies()).willReturn(List.of(policy));

    PolicyEvaluationContext context = new PolicyEvaluationContext(
        "tenant1",
        "alice",
        Set.of(),
        "10.0.0.10",
        "KR",
        ZonedDateTime.now());

    PolicyEvaluationResult result = sessionPolicyService.evaluate(context);

    assertThat(result.allowed()).isFalse();
    assertThat(result.policyId()).isEqualTo(policy.id());
  }

  @Test
  void allowWhenTimeWindowMatches() {
    SessionPolicy policy = tenantPolicy("tenant1",
        rule("allow-business", PolicyEffect.ALLOW, PolicyConditionType.TIME_WINDOW,
            json("start", "06:00", "end", "20:00", "zone", "Asia/Seoul")));
    given(sessionPolicyRepository.getAllActivePolicies()).willReturn(List.of(policy));

    PolicyEvaluationContext context = new PolicyEvaluationContext(
        "tenant1",
        "alice",
        Set.of("engineering"),
        "10.0.0.10",
        "KR",
        ZonedDateTime.of(2025, 1, 1, 10, 0, 0, 0, ZoneId.of("Asia/Seoul"))
    );

    PolicyEvaluationResult result = sessionPolicyService.evaluate(context);

    assertThat(result.allowed()).isTrue();
    assertThat(result.policyId()).isEqualTo(policy.id());
  }

  @Test
  void denyWhenLocationBlocked() {
    SessionPolicy allowPolicy = tenantPolicy("tenant1",
        rule("allow-working-hours", PolicyEffect.ALLOW, PolicyConditionType.TIME_WINDOW,
            json("start", "06:00", "end", "20:00", "zone", "Asia/Seoul")));
    SessionPolicy denyPolicy = tenantPolicy("tenant1",
        rule("deny-location", PolicyEffect.DENY, PolicyConditionType.LOCATION,
            json("countries", List.of("CN", "RU"))));

    given(sessionPolicyRepository.getAllActivePolicies()).willReturn(List.of(denyPolicy, allowPolicy));

    PolicyEvaluationContext context = new PolicyEvaluationContext(
        "tenant1",
        "alice",
        Set.of("engineering"),
        "10.0.0.10",
        "CN",
        ZonedDateTime.now());

    PolicyEvaluationResult result = sessionPolicyService.evaluate(context);

    assertThat(result.allowed()).isFalse();
    assertThat(result.policyId()).isEqualTo(denyPolicy.id());
  }

  @Test
  void ignoresExcludedUser() {
    SessionPolicy policy = SessionPolicy.create(
        "tenant1 deny",
        null,
        10,
        PolicyStatus.ACTIVE,
        false,
        Instant.now(),
        0L);
    ReflectionTestUtils.setField(policy, "id", 99L);

    SessionPolicyScope includeTenant = assignment(nextId++, PolicyScopeType.TENANT,
        "tenant1", false);
    SessionPolicyScope excludeUser = assignment(nextId++, PolicyScopeType.USER,
        "alice", true);
    SessionPolicyRule denyRule = rule("deny-all", PolicyEffect.DENY,
        PolicyConditionType.TIME_WINDOW,
        json("start", "00:00", "end", "23:59", "zone", "Asia/Seoul"));

    policy.replaceAssignments(List.of(includeTenant, excludeUser));
    policy.replaceRules(List.of(denyRule));

    given(sessionPolicyRepository.getAllActivePolicies()).willReturn(List.of(policy));

    PolicyEvaluationContext context = new PolicyEvaluationContext(
        "tenant1", "alice", Set.of(), "127.0.0.1", "KR", ZonedDateTime.now());

    PolicyEvaluationResult result = sessionPolicyService.evaluate(context);

    assertThat(result.allowed()).isTrue();
    assertThat(result.policyId()).isNull();
  }

  @Test
  void appliesOnlyWhenAllIncludeScopesMatch() {
    SessionPolicy policy = SessionPolicy.create(
        "tenant1 scoped policy",
        null,
        50,
        PolicyStatus.ACTIVE,
        false,
        Instant.now(),
        0L);
    ReflectionTestUtils.setField(policy, "id", nextId++);

    policy.addAssignment(assignment(nextId++, PolicyScopeType.TENANT, "tenant1", false));
    policy.addAssignment(assignment(nextId++, PolicyScopeType.GROUP, "engineering", false));
    policy.addAssignment(assignment(nextId++, PolicyScopeType.USER, "alice", false));
    SessionPolicyRule denyRule = rule("deny-specific", PolicyEffect.DENY,
        PolicyConditionType.TIME_WINDOW,
        json("start", "00:00", "end", "23:59", "zone", "Asia/Seoul"));
    policy.replaceRules(List.of(denyRule));

    given(sessionPolicyRepository.getAllActivePolicies()).willReturn(List.of(policy));

    PolicyEvaluationContext matchingContext = new PolicyEvaluationContext(
        "tenant1",
        "alice",
        Set.of("engineering"),
        "127.0.0.1",
        "KR",
        ZonedDateTime.now());

    PolicyEvaluationResult matched = sessionPolicyService.evaluate(matchingContext);
    assertThat(matched.allowed()).isFalse();
    assertThat(matched.policyId()).isEqualTo(policy.id());

    PolicyEvaluationContext differentUser = new PolicyEvaluationContext(
        "tenant1",
        "bob",
        Set.of("engineering"),
        "127.0.0.1",
        "KR",
        ZonedDateTime.now());

    PolicyEvaluationResult userMiss = sessionPolicyService.evaluate(differentUser);
    assertThat(userMiss.allowed()).isTrue();
    assertThat(userMiss.policyId()).isNull();

    PolicyEvaluationContext differentGroup = new PolicyEvaluationContext(
        "tenant1",
        "alice",
        Set.of("sales"),
        "127.0.0.1",
        "KR",
        ZonedDateTime.now());

    PolicyEvaluationResult groupMiss = sessionPolicyService.evaluate(differentGroup);
    assertThat(groupMiss.allowed()).isTrue();
    assertThat(groupMiss.policyId()).isNull();
  }

  private SessionPolicy tenantPolicy(String tenantId, SessionPolicyRule rule) {
    SessionPolicy policy = SessionPolicy.create(
        tenantId + " policy",
        null,
        100,
        PolicyStatus.ACTIVE,
        false,
        Instant.now(),
        0L);
    ReflectionTestUtils.setField(policy, "id", nextId++);
    SessionPolicyScope tenantAssignment = assignment(nextId++, PolicyScopeType.TENANT,
        tenantId, false);
    policy.replaceAssignments(List.of(tenantAssignment));
    policy.replaceRules(List.of(rule));
    return policy;
  }

  private SessionPolicyRule rule(String name, PolicyEffect effect, PolicyConditionType type,
      String conditionJson) {
    SessionPolicyRule rule = SessionPolicyRule.create(null, name, 1, PolicyStatus.ACTIVE, type,
        conditionJson, effect, Instant.now(), 0L);
    ReflectionTestUtils.setField(rule, "id", nextId++);
    SessionPolicyScope exclusion = SessionPolicyScope.ruleScope(null, PolicyScopeType.USER,
        "nobody", Instant.now(), 0L);
    ReflectionTestUtils.setField(exclusion, "id", nextId++);
    rule.replaceExclusions(List.of(exclusion));
    return rule;
  }

  private SessionPolicyScope assignment(long id, PolicyScopeType scopeType, String scopeValue,
      boolean excluded) {
    SessionPolicyScope assignment = SessionPolicyScope.policyScope(null, scopeType,
        scopeValue, excluded, Instant.now(), 0L);
    ReflectionTestUtils.setField(assignment, "id", id);
    return assignment;
  }

  private String json(Object... entries) {
    MapBuilder builder = new MapBuilder();
    for (int i = 0; i < entries.length; i += 2) {
      builder.put(entries[i].toString(), entries[i + 1]);
    }
    try {
      return objectMapper.writeValueAsString(builder.build());
    } catch (JsonProcessingException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static final class MapBuilder {
    private final java.util.LinkedHashMap<String, Object> map = new java.util.LinkedHashMap<>();

    MapBuilder put(String key, Object value) {
      map.put(key, value);
      return this;
    }

    java.util.Map<String, Object> build() {
      return map;
    }
  }
}

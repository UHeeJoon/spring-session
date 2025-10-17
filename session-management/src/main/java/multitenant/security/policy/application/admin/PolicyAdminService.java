package multitenant.security.policy.application.admin;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.application.SessionPolicyService;
import multitenant.security.policy.application.admin.PolicySummary.PolicySummaryRule;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyScope;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyJpaRepository;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import multitenant.security.policy.web.dto.PolicyCreationForm;
import multitenant.security.policy.web.dto.PolicyTestForm;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

@Service
@Transactional
public class PolicyAdminService {

  private final SessionPolicyRepository queryRepository;
  private final SessionPolicyJpaRepository commandRepository;
  private final SessionPolicyService sessionPolicyService;
  private final ObjectMapper objectMapper;
  private final Clock clock;

  public PolicyAdminService(SessionPolicyRepository queryRepository,
      SessionPolicyJpaRepository commandRepository,
      SessionPolicyService sessionPolicyService,
      ObjectMapper objectMapper,
      Clock clock) {
    this.queryRepository = queryRepository;
    this.commandRepository = commandRepository;
    this.sessionPolicyService = sessionPolicyService;
    this.objectMapper = objectMapper;
    this.clock = clock;
  }

  public SessionPolicy createPolicy(PolicyCreationForm form) {
    validateCreationForm(form);
    Instant now = clock.instant();

    SessionPolicy policyEntity = SessionPolicy.create(
        form.getName().trim(),
        null,
        form.getPriority() == null ? 100 : form.getPriority(),
        form.isActive() ? PolicyStatus.ACTIVE : PolicyStatus.INACTIVE,
        false,
        now,
        0L
    );

    appendAssignments(policyEntity, form, now);
    appendRule(policyEntity, form, now);

    return commandRepository.save(policyEntity);
  }

  @Transactional(readOnly = true)
  public SessionPolicy getPolicy(Long policyId) {
    return queryRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
  }

  public SessionPolicy updatePolicy(Long policyId, PolicyCreationForm form) {
    validateCreationForm(form);
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    Instant now = clock.instant();

    entity.update(
        form.getName().trim(),
        null,
        form.getPriority() == null ? 100 : form.getPriority(),
        form.isActive() ? PolicyStatus.ACTIVE : PolicyStatus.INACTIVE,
        false,
        now,
        0L
    );

    appendAssignments(entity, form, now);

    appendRule(entity, form, now);

    return commandRepository.save(entity);
  }

  public void togglePolicy(Long policyId) {
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    entity.toggleStatus(clock.instant(), 0L);
  }

  public void deletePolicy(Long policyId) {
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    commandRepository.delete(entity);
  }

  @Transactional(readOnly = true)
  public List<PolicySummary> findAllPolicies() {
    return queryRepository.findAll().stream()
        .sorted(Comparator.comparingInt(SessionPolicy::order).thenComparing(SessionPolicy::id))
        .map(this::toSummary)
        .collect(Collectors.toList());
  }

  @Transactional(readOnly = true)
  public PolicyTestOutcome evaluatePolicy(PolicyTestForm form) {
    PolicyEvaluationContext context = toEvaluationContext(form);
    PolicyEvaluationResult result = sessionPolicyService.evaluate(context);
    return new PolicyTestOutcome(context, result);
  }

  private void validateCreationForm(PolicyCreationForm form) {
    if (!StringUtils.hasText(form.getName())) {
      throw new IllegalArgumentException("정책 이름을 입력하세요.");
    }
    if (!StringUtils.hasText(form.getTenantId())) {
      throw new IllegalArgumentException("테넌트 ID를 입력하세요.");
    }
    if (form.getConditionType() == null) {
      throw new IllegalArgumentException("정책 조건 유형을 선택하세요.");
    }
    if (form.getEffect() == null) {
      throw new IllegalArgumentException("허용/차단 효과를 선택하세요.");
    }
  }

  private void appendAssignments(SessionPolicy policyEntity, PolicyCreationForm form,
      Instant now) {
    List<SessionPolicyScope> assignments = new java.util.ArrayList<>();

    Set<String> groupIds = parseTokenSet(form.getGroupIds());
    Set<String> excludedGroupIds = parseTokenSet(form.getExcludedGroupIds());
    ensureDisjoint(groupIds, excludedGroupIds, "그룹 ID");

    Set<String> userIds = parseTokenSet(form.getUserIds());
    Set<String> excludedUserIds = parseTokenSet(form.getExcludedUserIds());
    ensureDisjoint(userIds, excludedUserIds, "사용자 ID");

    // tenant include (required)
    assignments.add(SessionPolicyScope.policyScope(null, PolicyScopeType.TENANT,
        form.getTenantId().trim(), false, now, 0L));

    groupIds.forEach(group -> assignments.add(SessionPolicyScope.policyScope(null,
        PolicyScopeType.GROUP, group, false, now, 0L)));
    excludedGroupIds.forEach(group -> assignments.add(SessionPolicyScope.policyScope(null,
        PolicyScopeType.GROUP, group, true, now, 0L)));

    userIds.forEach(user -> assignments.add(SessionPolicyScope.policyScope(null,
        PolicyScopeType.USER, user, false, now, 0L)));
    excludedUserIds.forEach(user -> assignments.add(SessionPolicyScope.policyScope(null,
        PolicyScopeType.USER, user, true, now, 0L)));

    policyEntity.replaceAssignments(assignments);
  }

  private void appendRule(SessionPolicy policyEntity, PolicyCreationForm form,
      Instant now) {
    SessionPolicyRule ruleEntity = SessionPolicyRule.create(null,
        form.getName().trim() + " rule",
        1,
        form.isActive() ? PolicyStatus.ACTIVE : PolicyStatus.INACTIVE,
        form.getConditionType(),
        buildConditionValue(form),
        form.getEffect() == null ? PolicyEffect.ALLOW : form.getEffect(),
        now,
        0L);

    ruleEntity.applySessionLimits(normalizeSessions(form.getMaxSessions()),
        normalizeMinutes(form.getMaxIdleMinutes()),
        normalizeMinutes(form.getMaxDurationMinutes()));

    policyEntity.replaceRules(List.of(ruleEntity));
  }

  private PolicySummary toSummary(SessionPolicy policy) {
    Map<PolicyScopeType, Map<Boolean, List<String>>> grouped = policy.assignments().stream()
        .collect(Collectors.groupingBy(SessionPolicyScope::scopeType,
            Collectors.groupingBy(SessionPolicyScope::excluded,
                Collectors.mapping(SessionPolicyScope::scopeValue,
                    Collectors.collectingAndThen(Collectors.toCollection(LinkedHashSet::new),
                        list -> list.stream().toList())))));

    List<String> tenantIncludes = grouped.getOrDefault(PolicyScopeType.TENANT, Map.of())
        .getOrDefault(false, List.of());
    List<String> tenantExcludes = grouped.getOrDefault(PolicyScopeType.TENANT, Map.of())
        .getOrDefault(true, List.of());
    List<String> groupIncludes = grouped.getOrDefault(PolicyScopeType.GROUP, Map.of())
        .getOrDefault(false, List.of());
    List<String> groupExcludes = grouped.getOrDefault(PolicyScopeType.GROUP, Map.of())
        .getOrDefault(true, List.of());
    List<String> userIncludes = grouped.getOrDefault(PolicyScopeType.USER, Map.of())
        .getOrDefault(false, List.of());
    List<String> userExcludes = grouped.getOrDefault(PolicyScopeType.USER, Map.of())
        .getOrDefault(true, List.of());

    List<PolicySummary.PolicySummaryRule> rules = policy.rules().stream()
        .map(PolicySummary.PolicySummaryRule::from)
        .toList();

    return new PolicySummary(
        policy.id(),
        policy.name(),
        policy.order(),
        policy.status(),
        policy.defaultPolicy(),
        tenantIncludes,
        tenantExcludes,
        groupIncludes,
        groupExcludes,
        userIncludes,
        userExcludes,
        rules
    );
  }

  private PolicyEvaluationContext toEvaluationContext(PolicyTestForm form) {
    Set<String> groups = parseTokenSet(form.getGroupIds());
    ZonedDateTime requestDateTime = resolveDateTime(form);
    return new PolicyEvaluationContext(
        blankToNull(form.getTenantId()),
        blankToNull(form.getUserId()),
        groups,
        blankToNull(form.getClientIp()),
        blankToNull(form.getCountryCode()),
        requestDateTime
    );
  }

  private ZonedDateTime resolveDateTime(PolicyTestForm form) {
    ZoneId zone = resolveZone(form.getZoneId());
    LocalDate date = parseLocalDate(form.getDate());
    LocalTime time = parseLocalTime(form.getTime());
    if (date != null && time != null) {
      return ZonedDateTime.of(date, time, zone);
    }
    return ZonedDateTime.now(zone);
  }

  private ZoneId resolveZone(String zoneId) {
    if (StringUtils.hasText(zoneId)) {
      try {
        return ZoneId.of(zoneId.trim());
      } catch (Exception ignored) {
      }
    }
    return ZoneId.systemDefault();
  }

  private LocalDate parseLocalDate(String value) {
    if (!StringUtils.hasText(value)) {
      return null;
    }
    return LocalDate.parse(value.trim());
  }

  private LocalTime parseLocalTime(String value) {
    if (!StringUtils.hasText(value)) {
      return null;
    }
    return LocalTime.parse(value.trim());
  }

  private String buildConditionValue(PolicyCreationForm form) {
    try {
      return switch (form.getConditionType()) {
        case TIME_WINDOW -> objectMapper.writeValueAsString(buildTimeWindowPayload(form));
        case IP_RANGE -> objectMapper.writeValueAsString(buildIpRangePayload(form));
        case LOCATION -> objectMapper.writeValueAsString(buildLocationPayload(form));
        case ANY -> objectMapper.writeValueAsString(Map.of());
      };
    } catch (JsonProcessingException ex) {
      throw new IllegalArgumentException("조건 값을 직렬화하는 중 오류가 발생했습니다.", ex);
    }
  }

  private Map<String, Object> buildTimeWindowPayload(PolicyCreationForm form) {
    if (!StringUtils.hasText(form.getTimeStart()) || !StringUtils.hasText(form.getTimeEnd())) {
      throw new IllegalArgumentException("시간대 정책은 시작/종료 시간을 모두 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("start", form.getTimeStart().trim());
    payload.put("end", form.getTimeEnd().trim());
    if (StringUtils.hasText(form.getTimeZoneId())) {
      payload.put("zone", form.getTimeZoneId().trim());
    }
    return payload;
  }

  private Map<String, Object> buildIpRangePayload(PolicyCreationForm form) {
    Set<String> cidrSet = parseTokenSet(form.getIpCidrs());
    if (cidrSet.isEmpty()) {
      throw new IllegalArgumentException("IP 대역 정책은 CIDR 값을 최소 1개 이상 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("cidr", new java.util.ArrayList<>(cidrSet));
    return payload;
  }

  private Map<String, Object> buildLocationPayload(PolicyCreationForm form) {
    Set<String> countries = parseTokenSet(form.getCountries());
    if (countries.isEmpty()) {
      throw new IllegalArgumentException("위치 기반 정책은 국가 코드를 최소 1개 이상 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("countries", new java.util.ArrayList<>(countries));
    return payload;
  }

  private Set<String> parseTokenSet(String value) {
    if (!StringUtils.hasText(value)) {
      return Set.of();
    }
    return Arrays.stream(value.split(",|\n"))
        .map(String::trim)
        .filter(StringUtils::hasText)
        .collect(Collectors.toCollection(LinkedHashSet::new));
  }

  private void ensureDisjoint(Set<String> includes, Set<String> excludes, String label) {
    if (includes.isEmpty() || excludes.isEmpty()) {
      return;
    }
    Set<String> intersection = includes.stream()
        .filter(excludes::contains)
        .collect(Collectors.toSet());
    if (!intersection.isEmpty()) {
      throw new IllegalArgumentException(label + " 제외 대상은 포함 대상과 겹칠 수 없습니다.");
    }
  }

  private String blankToNull(String value) {
    return StringUtils.hasText(value) ? value.trim() : null;
  }

  private Integer normalizeSessions(Integer value) {
    if (value == null) {
      return null;
    }
    return Math.max(0, value);
  }

  private Integer normalizeMinutes(Integer value) {
    if (value == null || value <= 0) {
      return null;
    }
    return value;
  }
}

package multitenant.security.policy.application.admin;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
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
import multitenant.security.policy.domain.*;
import multitenant.security.policy.infrastructure.cache.PolicyCacheEvictionPublisher;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyJpaRepository;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import multitenant.security.policy.infrastructure.jdbc.SessionPolicyScopeBulkRepository;
import multitenant.security.policy.web.dto.PolicyCreationForm;
import multitenant.security.policy.web.dto.PolicyMetadataForm;
import multitenant.security.policy.web.dto.PolicyRuleForm;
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
  private final SessionPolicyScopeBulkRepository scopeBulkRepository;
  private final PolicyCacheEvictionPublisher cacheEvictionPublisher;
  private final ObjectMapper objectMapper;
  private final Clock clock;

  public PolicyAdminService(SessionPolicyRepository queryRepository,
      SessionPolicyJpaRepository commandRepository,
      SessionPolicyService sessionPolicyService,
      SessionPolicyScopeBulkRepository scopeBulkRepository,
      PolicyCacheEvictionPublisher cacheEvictionPublisher,
      ObjectMapper objectMapper,
      Clock clock) {
    this.queryRepository = queryRepository;
    this.commandRepository = commandRepository;
    this.sessionPolicyService = sessionPolicyService;
    this.scopeBulkRepository = scopeBulkRepository;
    this.cacheEvictionPublisher = cacheEvictionPublisher;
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

    List<SessionPolicyScopeCommand> scopeCommands = buildScopeCommands(form);
    configureRule(policyEntity, form, now);

    SessionPolicy saved = commandRepository.save(policyEntity);
    scopeBulkRepository.replacePolicyScopes(saved.id(), now, scopeCommands);
    cacheEvictionPublisher.publishEvictionAll();
    return getPolicy(saved.id());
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

    List<SessionPolicyScopeCommand> scopeCommands = buildScopeCommands(form);
    configureRule(entity, form, now);

    SessionPolicy saved = commandRepository.save(entity);
    scopeBulkRepository.replacePolicyScopes(saved.id(), now, scopeCommands);
    cacheEvictionPublisher.publishEvictionAll();
    return getPolicy(saved.id());
  }

  public PolicyMetadataForm getPolicyMetadata(Long policyId) {
    SessionPolicy policy = getPolicy(policyId);
    PolicyMetadataForm form = new PolicyMetadataForm();
    form.setPolicyId(policy.id());
    form.setName(policy.name());
    form.setDescription(policy.description());
    form.setPriority(policy.order());
    return form;
  }

  public SessionPolicy updatePolicyMetadata(Long policyId, PolicyMetadataForm form) {
    if (form == null) {
      throw new IllegalArgumentException("수정할 정보가 없습니다.");
    }
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    Instant now = clock.instant();
    entity.update(
        StringUtils.hasText(form.getName()) ? form.getName().trim() : entity.name(),
        StringUtils.hasText(form.getDescription()) ? form.getDescription().trim() : entity.description(),
        form.getPriority() == null ? entity.order() : form.getPriority(),
        entity.status(),
        entity.defaultPolicy(),
        now,
        0L
    );
    SessionPolicy saved = commandRepository.save(entity);
    cacheEvictionPublisher.publishEviction(saved.id());
    return getPolicy(saved.id());
  }

  public void togglePolicy(Long policyId) {
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    entity.toggleStatus(clock.instant(), 0L);
    cacheEvictionPublisher.publishEviction(policyId);
  }

  public void deletePolicy(Long policyId) {
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    commandRepository.delete(entity);
    cacheEvictionPublisher.publishEvictionAll();
  }

  public SessionPolicy toggleRule(Long policyId, Long ruleId) {
    SessionPolicy entity = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    SessionPolicyRule rule = entity.rules().stream()
        .filter(r -> r.id().equals(ruleId))
        .findFirst()
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 규칙입니다."));
    rule.toggleStatus(clock.instant(), 0L);
    SessionPolicy saved = commandRepository.save(entity);
    cacheEvictionPublisher.publishEviction(policyId);
    return getPolicy(saved.id());
  }

  public PolicyRuleForm getRuleForm(Long policyId, Long ruleId) {
    SessionPolicy policy = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    SessionPolicyRule rule = policy.rules().stream()
        .filter(r -> r.id().equals(ruleId))
        .findFirst()
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 규칙입니다."));
    return mapRuleToForm(policy, rule);
  }

  public SessionPolicy addRule(Long policyId, PolicyRuleForm form) {
    SessionPolicy policy = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));

    Instant now = clock.instant();
    PolicyConditionType type = form.getConditionType();
    if (type == null) {
      throw new IllegalArgumentException("조건 유형을 선택하세요.");
    }
    PolicyEffect effect = form.getEffect() == null ? PolicyEffect.ALLOW : form.getEffect();
    PolicyStatus status = form.getStatus() == null ? PolicyStatus.ACTIVE : form.getStatus();
    String conditionJson = buildConditionValue(type, form.getTimeStart(), form.getTimeEnd(),
        form.getTimeZoneId(), form.getIpCidrs(), form.getCountries());

    String ruleName = StringUtils.hasText(form.getName()) ? form.getName().trim()
        : policy.name() + " rule " + (policy.rules().size() + 1);

    // 새 규칙 생성
    SessionPolicyRule newRule = SessionPolicyRule.create(null,
        ruleName,
        policy.rules().size() + 1,  // 마지막 순서로 추가
        status,
        type,
        conditionJson,
        effect,
        now,
        0L);

    newRule.applySessionLimits(normalizeSessions(form.getMaxSessions()),
        normalizeMinutes(form.getMaxIdleMinutes()),
        normalizeMinutes(form.getMaxDurationMinutes()));

    policy.addRule(newRule);
    SessionPolicy saved = commandRepository.save(policy);
    cacheEvictionPublisher.publishEviction(policyId);
    return getPolicy(saved.id());
  }

  public SessionPolicy updateRule(Long policyId, Long ruleId, PolicyRuleForm form) {
    SessionPolicy policy = commandRepository.findById(policyId)
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 정책입니다."));
    SessionPolicyRule rule = policy.rules().stream()
        .filter(r -> r.id().equals(ruleId))
        .findFirst()
        .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 규칙입니다."));

    Instant now = clock.instant();
    PolicyConditionType type = form.getConditionType();
    if (type == null) {
      throw new IllegalArgumentException("조건 유형을 선택하세요.");
    }
    PolicyEffect effect = form.getEffect() == null ? PolicyEffect.ALLOW : form.getEffect();
    PolicyStatus status = form.getStatus() == null ? PolicyStatus.ACTIVE : form.getStatus();
    String conditionJson = buildConditionValue(type, form.getTimeStart(), form.getTimeEnd(),
        form.getTimeZoneId(), form.getIpCidrs(), form.getCountries());

    String ruleName = StringUtils.hasText(form.getName()) ? form.getName().trim() : rule.name();
    rule.updateDefinition(ruleName, status, type, conditionJson, effect, now, 0L);
    rule.applySessionLimits(normalizeSessions(form.getMaxSessions()),
        normalizeMinutes(form.getMaxIdleMinutes()),
        normalizeMinutes(form.getMaxDurationMinutes()));

    SessionPolicy saved = commandRepository.save(policy);
    cacheEvictionPublisher.publishEviction(policyId);
    return getPolicy(saved.id());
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

  private List<SessionPolicyScopeCommand> buildScopeCommands(PolicyCreationForm form) {
    List<SessionPolicyScopeCommand> commands = new java.util.ArrayList<>();

    Set<String> groupIds = parseTokenSet(form.getGroupIds());
    Set<String> excludedGroupIds = parseTokenSet(form.getExcludedGroupIds());
    ensureDisjoint(groupIds, excludedGroupIds, "그룹 ID");

    Set<String> userIds = parseTokenSet(form.getUserIds());
    Set<String> excludedUserIds = parseTokenSet(form.getExcludedUserIds());
    ensureDisjoint(userIds, excludedUserIds, "사용자 ID");

    commands.add(new SessionPolicyScopeCommand(PolicyScopeType.TENANT,
        form.getTenantId().trim(), PolicyScopeRole.INCLUDE));

    groupIds.forEach(group -> commands.add(new SessionPolicyScopeCommand(PolicyScopeType.GROUP,
        group, PolicyScopeRole.INCLUDE)));
    excludedGroupIds.forEach(group -> commands.add(new SessionPolicyScopeCommand(PolicyScopeType.GROUP,
        group, PolicyScopeRole.EXCLUDE)));

    userIds.forEach(user -> commands.add(new SessionPolicyScopeCommand(PolicyScopeType.USER,
        user, PolicyScopeRole.INCLUDE)));
    excludedUserIds.forEach(user -> commands.add(new SessionPolicyScopeCommand(PolicyScopeType.USER,
        user, PolicyScopeRole.EXCLUDE)));

    return commands;
  }

  private void configureRule(SessionPolicy policyEntity, PolicyCreationForm form, Instant now) {
    SessionPolicyRule ruleEntity = policyEntity.rules().isEmpty() ? null
        : policyEntity.rules().get(0);

    PolicyStatus status = form.isActive() ? PolicyStatus.ACTIVE : PolicyStatus.INACTIVE;
    PolicyEffect effect = form.getEffect() == null ? PolicyEffect.ALLOW : form.getEffect();
    String ruleName = form.getName().trim() + " rule";
    String conditionValue = buildConditionValue(form.getConditionType(),
        form.getTimeStart(), form.getTimeEnd(), form.getTimeZoneId(),
        form.getIpCidrs(), form.getCountries());

    Integer maxSessions = normalizeSessions(form.getMaxSessions());
    Integer maxIdle = normalizeMinutes(form.getMaxIdleMinutes());
    Integer maxDuration = normalizeMinutes(form.getMaxDurationMinutes());

    if (ruleEntity == null) {
      SessionPolicyRule newRule = SessionPolicyRule.create(null,
          ruleName,
          1,
          status,
          form.getConditionType(),
          conditionValue,
          effect,
          now,
          0L);
      newRule.applySessionLimits(maxSessions, maxIdle, maxDuration);
      policyEntity.replaceRules(List.of(newRule));
    } else {
      ruleEntity.updateDefinition(ruleName, status, form.getConditionType(), conditionValue,
          effect, now, 0L);
      ruleEntity.applySessionLimits(maxSessions, maxIdle, maxDuration);
    }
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
        .collect(Collectors.toMap(SessionPolicyRule::id,
            PolicySummary.PolicySummaryRule::from,
            (existing, ignore) -> existing,
            LinkedHashMap::new))
        .values().stream().toList();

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

  private String buildConditionValue(PolicyConditionType type, String timeStart, String timeEnd,
      String timeZoneId, String ipCidrs, String countries) {
    try {
      return switch (type) {
        case TIME_WINDOW -> objectMapper.writeValueAsString(
            buildTimeWindowPayload(timeStart, timeEnd, timeZoneId));
        case IP_RANGE -> objectMapper.writeValueAsString(buildIpRangePayload(ipCidrs));
        case LOCATION -> objectMapper.writeValueAsString(buildLocationPayload(countries));
        case ANY -> objectMapper.writeValueAsString(Map.of());
      };
    } catch (JsonProcessingException ex) {
      throw new IllegalArgumentException("조건 값을 직렬화하는 중 오류가 발생했습니다.", ex);
    }
  }

  private Map<String, Object> buildTimeWindowPayload(String start, String end, String zoneId) {
    if (!StringUtils.hasText(start) || !StringUtils.hasText(end)) {
      throw new IllegalArgumentException("시간대 정책은 시작/종료 시간을 모두 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("start", start.trim());
    payload.put("end", end.trim());
    if (StringUtils.hasText(zoneId)) {
      payload.put("zone", zoneId.trim());
    }
    return payload;
  }

  private Map<String, Object> buildIpRangePayload(String cidrs) {
    Set<String> cidrSet = parseTokenSet(cidrs);
    if (cidrSet.isEmpty()) {
      throw new IllegalArgumentException("IP 대역 정책은 CIDR 값을 최소 1개 이상 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("cidr", new java.util.ArrayList<>(cidrSet));
    return payload;
  }

  private Map<String, Object> buildLocationPayload(String countries) {
    Set<String> countrySet = parseTokenSet(countries);
    if (countrySet.isEmpty()) {
      throw new IllegalArgumentException("위치 기반 정책은 국가 코드를 최소 1개 이상 입력해야 합니다.");
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("countries", new java.util.ArrayList<>(countrySet));
    return payload;
  }

  private PolicyRuleForm mapRuleToForm(SessionPolicy policy, SessionPolicyRule rule) {
    PolicyRuleForm form = new PolicyRuleForm();
    form.setPolicyId(policy.id());
    form.setRuleId(rule.id());
    form.setName(rule.name());
    form.setConditionType(rule.conditionType());
    form.setEffect(rule.effect() == null ? PolicyEffect.ALLOW : rule.effect());
    form.setStatus(rule.status());
    form.setMaxSessions(rule.sessionMaxSessions() == 0 ? null : rule.sessionMaxSessions());
    form.setMaxIdleMinutes(rule.sessionIdleTimeoutMinutes());
    form.setMaxDurationMinutes(rule.sessionMaxLifetimeMinutes());
    try {
      if (rule.conditionType() == PolicyConditionType.TIME_WINDOW) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setTimeStart(textOrNull(node, "start"));
        form.setTimeEnd(textOrNull(node, "end"));
        form.setTimeZoneId(textOrNull(node, "zone"));
      } else if (rule.conditionType() == PolicyConditionType.IP_RANGE) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setIpCidrs(arrayToLines(node.get("cidr")));
      } else if (rule.conditionType() == PolicyConditionType.LOCATION) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setCountries(arrayToLines(node.get("countries")));
      }
    } catch (JsonProcessingException ex) {
      // ignore parsing error and leave fields empty
    }
    return form;
  }

  private String textOrNull(JsonNode node, String field) {
    if (node == null) {
      return null;
    }
    JsonNode child = node.get(field);
    if (child == null || child.isNull()) {
      return null;
    }
    String value = child.asText();
    return StringUtils.hasText(value) ? value : null;
  }

  private String arrayToLines(JsonNode arrayNode) {
    if (arrayNode == null || !arrayNode.isArray() || arrayNode.isEmpty()) {
      return null;
    }
    List<String> values = new java.util.ArrayList<>();
    arrayNode.forEach(element -> {
      if (element != null && !element.isNull() && StringUtils.hasText(element.asText())) {
        values.add(element.asText().trim());
      }
    });
    return values.isEmpty() ? null : String.join("\n", values);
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

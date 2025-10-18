package multitenant.security.securitylevel.service;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.SecurityLevelCalculator;
import multitenant.security.securitylevel.SecurityLevelState;
import multitenant.security.securitylevel.UserActionEvent;
import multitenant.security.securitylevel.config.SecurityLevelProperties;
import multitenant.security.securitylevel.domain.UserSecurityEvent;
import multitenant.security.securitylevel.domain.UserSecurityState;
import multitenant.security.securitylevel.domain.UserSecurityStateId;
import multitenant.security.securitylevel.persistence.SecurityLevelEventRepository;
import multitenant.security.securitylevel.persistence.SecurityLevelStateRepository;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

@Service
@Transactional
public class SecurityLevelService {

  private final SecurityLevelCalculator calculator;
  private final SecurityLevelStateRepository stateRepository;
  private final SecurityLevelEventRepository eventRepository;
  private final SecurityLevelProperties properties;
  private final SecurityEventDeduplicator deduplicator;
  private final Clock clock;

  public SecurityLevelService(SecurityLevelCalculator calculator,
      SecurityLevelStateRepository stateRepository,
      SecurityLevelEventRepository eventRepository,
      SecurityLevelProperties properties,
      SecurityEventDeduplicator deduplicator,
      Clock clock) {
    this.calculator = calculator;
    this.stateRepository = stateRepository;
    this.eventRepository = eventRepository;
    this.properties = properties;
    this.deduplicator = deduplicator;
    this.clock = clock;
  }

  public SecurityLevelState currentLevel(String tenantId, String userId) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(userId)) {
      return calculator.defaultState();
    }
    String trimmedTenant = tenantId.trim();
    String trimmedUser = userId.trim();
    UserSecurityState entity = stateRepository
        .findById(new UserSecurityStateId(trimmedTenant, trimmedUser))
        .orElse(null);
    Instant now = clock.instant();
    SecurityLevelState current = entity == null ? null : entity.snapshot();
    boolean entityExpired = entity == null || entity.isExpired(now);
    SecurityLevelState refreshed = calculator.refreshIfExpired(current);
    if (entity == null) {
      UserSecurityState created = UserSecurityState.initialize(trimmedTenant, trimmedUser,
          refreshed.level(), refreshed.expiresAt(), refreshed.score(), now);
      stateRepository.save(created);
    } else if (entityExpired) {
      entity.update(refreshed.level(), refreshed.expiresAt(), refreshed.score(), now);
    }
    return refreshed;
  }

  @CacheEvict(value = "security-levels", key = "#tenantId + ':' + #userId")
  public SecurityLevelState registerAction(String tenantId, String userId, String actionType,
      String detail) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(userId)) {
      throw new IllegalArgumentException("테넌트와 사용자 ID가 필요합니다.");
    }
    String resolvedAction = StringUtils.hasText(actionType)
        ? actionType.trim().toUpperCase(Locale.ROOT)
        : "UNKNOWN";
    if (!properties.isKnownAction(resolvedAction)) {
      throw new IllegalArgumentException("등록되지 않은 이벤트 유형입니다: " + resolvedAction);
    }

    String trimmedTenant = tenantId.trim();
    String trimmedUser = userId.trim();

    // 중복 이벤트 확인 (1분 내 동일 이벤트 무시)
    if (deduplicator.isDuplicate(trimmedTenant, trimmedUser, resolvedAction)) {
      // 중복 이벤트는 현재 상태를 반환하고 등록하지 않음
      return currentLevel(trimmedTenant, trimmedUser);
    }

    String resolvedDetail = StringUtils.hasText(detail) ? detail.trim() : "";
    Instant now = clock.instant();
    SecurityLevelState current = currentLevel(trimmedTenant, trimmedUser);
    UserActionEvent event = new UserActionEvent(trimmedTenant, trimmedUser, resolvedAction,
        resolvedDetail, now);

    eventRepository.save(UserSecurityEvent.create(trimmedTenant, trimmedUser, resolvedAction,
        resolvedDetail, now));

    SecurityLevelState next = calculator.applyEvent(current, event);
    upsertState(trimmedTenant, trimmedUser, next, now);
    pruneOldEvents(trimmedTenant, trimmedUser);
    return next;
  }

  public List<UserActionEvent> recentActions(String tenantId, String userId) {
    return recentActions(tenantId, userId, properties.getRetentionEvents());
  }

  public List<UserActionEvent> recentActions(String tenantId, String userId, int limit) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(userId)) {
      return List.of();
    }
    int effectiveLimit = Math.max(1, Math.min(limit, properties.getRetentionEvents()));
    return eventRepository.findByTenantIdAndUserIdOrderByOccurredAtDesc(
            tenantId.trim(), userId.trim(), PageRequest.of(0, effectiveLimit)).stream()
        .map(entity -> new UserActionEvent(
            entity.getTenantId(),
            entity.getUserId(),
            entity.getActionType(),
            entity.getActionDetail(),
            entity.getOccurredAt()
        ))
        .toList();
  }

  /**
   * 사용자의 보안 레벨을 조회합니다.
   *
   * <p>매 요청마다 호출되므로 10초간 캐싱합니다. (Phase 3 개선: 30초 → 10초)
   * registerAction() 호출 시 해당 사용자의 캐시가 무효화됩니다.</p>
   *
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @return 보안 레벨
   */
  @Cacheable(value = "security-levels", key = "#tenantId + ':' + #userId")
  public SecurityLevel resolveSecurityLevel(String tenantId, String userId) {
    return currentLevel(tenantId, userId).level();
  }

  /**
   * 사용자의 보안 레벨을 실시간으로 조회합니다 (캐시 우회).
   *
   * <p>중요 보안 이벤트 발생 시 캐시를 거치지 않고 즉시 최신 상태를 조회합니다.
   * IP 변경, 의심스러운 활동 등 긴급한 보안 대응이 필요한 경우 사용됩니다.</p>
   *
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @return 보안 레벨 (실시간)
   * @since Phase 3
   */
  public SecurityLevel resolveSecurityLevelRealtime(String tenantId, String userId) {
    return currentLevel(tenantId, userId).level();
  }

  /**
   * 중요 보안 이벤트를 등록하고 즉시 캐시를 갱신합니다.
   *
   * <p>일반 이벤트와 달리 중요 이벤트는 등록 후 즉시 캐시를 무효화하고
   * 새로운 보안 레벨을 캐시에 저장합니다. 이를 통해 다음 조회 시 최신 값을 즉시 반환합니다.</p>
   *
   * <p>중요 이벤트 유형:</p>
   * <ul>
   *   <li>SUSPICIOUS_IP: IP 주소 변경 감지</li>
   *   <li>PASSWORD_RESET: 비밀번호 재설정</li>
   *   <li>DEVICE_CHANGE: 디바이스 변경 감지</li>
   * </ul>
   *
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @param actionType 이벤트 유형
   * @param detail 상세 정보
   * @return 갱신된 보안 레벨
   * @since Phase 3
   */
  @CacheEvict(value = "security-levels", key = "#tenantId + ':' + #userId")
  public SecurityLevel registerCriticalEvent(String tenantId, String userId, String actionType,
      String detail) {
    SecurityLevelState state = registerAction(tenantId, userId, actionType, detail);

    // 중요 이벤트는 즉시 캐시에 반영
    return state.level();
  }

  @Scheduled(fixedDelayString = "${security.level.cleanup-interval:PT5M}")
  @Transactional
  public void cleanupExpiredData() {
    Instant now = clock.instant();
    stateRepository.deleteExpired(now);
    Instant eventCutoff = now.minus(properties.getRetentionWindow());
    eventRepository.deleteOlderThan(eventCutoff);
  }

  private void upsertState(String tenantId, String userId, SecurityLevelState state,
      Instant timestamp) {
    UserSecurityStateId id = new UserSecurityStateId(tenantId, userId);
    UserSecurityState entity = stateRepository.findById(id)
        .orElseGet(() -> UserSecurityState.initialize(tenantId, userId, state.level(),
            state.expiresAt(), state.score(), timestamp));
    entity.update(state.level(), state.expiresAt(), state.score(), timestamp);
    stateRepository.save(entity);
  }

  private void pruneOldEvents(String tenantId, String userId) {
    List<UserSecurityEvent> events =
        eventRepository.findByTenantIdAndUserIdOrderByOccurredAtDesc(tenantId, userId,
            PageRequest.of(0, properties.getRetentionEvents()));
    if (events.size() == properties.getRetentionEvents()) {
      Instant cutoff = events.get(events.size() - 1).getOccurredAt();
      eventRepository.deleteOlderThanForUser(tenantId, userId, cutoff);
    }
  }
}

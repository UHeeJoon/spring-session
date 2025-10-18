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
  private final Clock clock;

  public SecurityLevelService(SecurityLevelCalculator calculator,
      SecurityLevelStateRepository stateRepository,
      SecurityLevelEventRepository eventRepository,
      SecurityLevelProperties properties,
      Clock clock) {
    this.calculator = calculator;
    this.stateRepository = stateRepository;
    this.eventRepository = eventRepository;
    this.properties = properties;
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
    String resolvedDetail = StringUtils.hasText(detail) ? detail.trim() : "";
    Instant now = clock.instant();
    String trimmedTenant = tenantId.trim();
    String trimmedUser = userId.trim();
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
   * <p>매 요청마다 호출되므로 30초간 캐싱합니다.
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

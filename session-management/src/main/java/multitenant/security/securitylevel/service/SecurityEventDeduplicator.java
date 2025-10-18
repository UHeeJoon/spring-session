package multitenant.security.securitylevel.service;

import java.time.Duration;
import java.util.concurrent.TimeUnit;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * 보안 이벤트 중복 방지를 위한 컴포넌트.
 *
 * <p>Redis를 사용하여 동일한 이벤트가 짧은 시간 내에 중복 등록되는 것을 방지합니다.
 * 예: 동일 사용자가 1분 내에 동일한 보안 이벤트를 여러 번 트리거하는 경우 한 번만 기록</p>
 *
 * <h3>사용 예시</h3>
 * <pre>{@code
 * if (!deduplicator.isDuplicate(tenantId, userId, eventType)) {
 *     // 이벤트 등록
 *     securityEventRepository.save(event);
 * }
 * }</pre>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SecurityEventDeduplicator {

  private final StringRedisTemplate redisTemplate;
  private static final String KEY_PREFIX = "security:event:dedup:";
  private static final Duration DEFAULT_WINDOW = Duration.ofMinutes(1);

  /**
   * 이벤트 중복 여부를 확인하고 중복이 아니면 키를 설정합니다.
   *
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @param eventType 이벤트 타입
   * @return 중복 이벤트인 경우 true
   */
  public boolean isDuplicate(String tenantId, String userId, String eventType) {
    return isDuplicate(tenantId, userId, eventType, DEFAULT_WINDOW);
  }

  /**
   * 이벤트 중복 여부를 확인하고 중복이 아니면 키를 설정합니다.
   *
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @param eventType 이벤트 타입
   * @param window 중복 방지 시간 윈도우
   * @return 중복 이벤트인 경우 true
   */
  public boolean isDuplicate(String tenantId, String userId, String eventType, Duration window) {
    String key = buildKey(tenantId, userId, eventType);

    try {
      // SET NX (Not eXists) - 키가 없을 때만 설정
      Boolean success = redisTemplate.opsForValue()
          .setIfAbsent(key, "1", window.toMillis(), TimeUnit.MILLISECONDS);

      if (Boolean.TRUE.equals(success)) {
        // 키가 새로 설정됨 = 중복 아님
        log.debug("New security event recorded: tenant={}, userId={}, eventType={}",
            tenantId, userId, eventType);
        return false;
      } else {
        // 키가 이미 존재 = 중복
        log.info("Duplicate security event ignored: tenant={}, userId={}, eventType={}",
            tenantId, userId, eventType);
        return true;
      }
    } catch (Exception e) {
      // Redis 장애 시에도 이벤트는 등록되도록 false 반환
      log.error("Failed to check event duplication, allowing event: tenant={}, userId={}, eventType={}",
          tenantId, userId, eventType, e);
      return false;
    }
  }

  /**
   * 특정 이벤트의 중복 방지 키를 수동으로 제거합니다.
   */
  public void clearDeduplication(String tenantId, String userId, String eventType) {
    String key = buildKey(tenantId, userId, eventType);
    try {
      redisTemplate.delete(key);
      log.debug("Cleared deduplication key: {}", key);
    } catch (Exception e) {
      log.warn("Failed to clear deduplication key: {}", key, e);
    }
  }

  private String buildKey(String tenantId, String userId, String eventType) {
    return KEY_PREFIX + tenantId + ":" + userId + ":" + eventType;
  }
}

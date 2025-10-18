package multitenant.security.policy.infrastructure.cache;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

/**
 * 정책 캐시 무효화 이벤트를 Redis Pub/Sub으로 전파합니다.
 *
 * <h3>분산 환경 캐시 동기화</h3>
 * <pre>
 * [서버 A] 정책 업데이트
 *    ↓
 * [서버 A] Redis에 PUBLISH "policy-cache-evict"
 *    ↓
 * [Redis] 모든 구독 서버에 메시지 전파
 *    ↓
 * [서버 B, C, D] 캐시 무효화 수신
 *    ↓
 * [모든 서버] 로컬 캐시 evict
 * </pre>
 *
 * @since Phase 3
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PolicyCacheEvictionPublisher {

    private static final String CHANNEL = "policy-cache-evict";

    private final StringRedisTemplate redisTemplate;

    /**
     * 정책 캐시 무효화 이벤트를 발행합니다.
     *
     * @param policyId 변경된 정책 ID (null이면 전체 캐시 무효화)
     */
    public void publishEviction(Long policyId) {
        try {
            String message = policyId != null ? policyId.toString() : "ALL";
            redisTemplate.convertAndSend(CHANNEL, message);
            log.info("Published policy cache eviction: policyId={}", message);
        } catch (Exception e) {
            log.error("Failed to publish policy cache eviction event", e);
            // Pub/Sub 실패해도 로컬 캐시는 무효화됨
        }
    }

    /**
     * 전체 정책 캐시 무효화 이벤트를 발행합니다.
     */
    public void publishEvictionAll() {
        publishEviction(null);
    }
}

package multitenant.security.policy.infrastructure.cache;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.CacheManager;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.stereotype.Component;

/**
 * Redis Pub/Sub으로 수신한 정책 캐시 무효화 이벤트를 처리합니다.
 *
 * <p>다른 서버에서 정책을 업데이트하면 해당 이벤트를 수신하여
 * 로컬 캐시를 무효화합니다.</p>
 *
 * @since Phase 3
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class PolicyCacheEvictionListener implements MessageListener {

    private final CacheManager cacheManager;

    @Override
    public void onMessage(Message message, byte[] pattern) {
        try {
            String policyId = new String(message.getBody());
            log.info("Received policy cache eviction event: policyId={}", policyId);

            // 정책 캐시 무효화
            var cache = cacheManager.getCache("session-policies");
            if (cache != null) {
                if ("ALL".equals(policyId)) {
                    cache.clear();
                    log.info("Cleared all policy cache");
                } else {
                    // 특정 정책 변경 시에도 전체 캐시 무효화
                    // (정책 목록 자체가 변경되므로 "all-active" 키 무효화)
                    cache.evict("all-active");
                    log.info("Evicted policy cache for key: all-active");
                }
            }
        } catch (Exception e) {
            log.error("Failed to process policy cache eviction event", e);
        }
    }
}

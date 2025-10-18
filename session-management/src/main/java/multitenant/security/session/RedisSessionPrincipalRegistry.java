package multitenant.security.session;

import java.time.Duration;
import java.util.Locale;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * Redis 기반 세션 프린시펄 레지스트리.
 *
 * <p>InMemory 구현과 달리 Redis를 사용하여 분산 환경에서도 일관된
 * 세션 관리가 가능합니다. TTL을 통해 자동으로 만료된 항목을 정리합니다.</p>
 *
 * <h3>Redis 키 구조</h3>
 * <pre>
 * octatco:sso:principals:{tenantId} → Set[principalKey1, principalKey2, ...]
 * </pre>
 *
 * <p>세션 데이터와 동일한 네임스페이스(octatco:sso)를 사용하여 테넌트 격리를 보장합니다.</p>
 *
 * @since Phase 2
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RedisSessionPrincipalRegistry implements PrincipalRegistry {

    private static final String KEY_PREFIX = "octatco:sso:principals:";
    private static final Duration DEFAULT_TTL = Duration.ofHours(24);

    private final StringRedisTemplate redisTemplate;

    @Override
    public void register(String tenantId, String principalKey) {
        if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
            log.warn("빈 tenantId 또는 principalKey로 등록 시도: tenantId={}, principalKey={}",
                tenantId, principalKey);
            return;
        }

        String key = buildKey(tenantId);
        try {
            redisTemplate.opsForSet().add(key, principalKey);
            // TTL 설정: 세트가 비어있지 않은 동안 자동 만료 방지
            redisTemplate.expire(key, DEFAULT_TTL);

            log.debug("프린시펄 등록: tenant={}, principal={}", tenantId, principalKey);
        } catch (Exception e) {
            log.error("프린시펄 등록 실패: tenant={}, principal={}", tenantId, principalKey, e);
        }
    }

    @Override
    public Set<String> principalsForTenant(String tenantId) {
        if (!StringUtils.hasText(tenantId)) {
            return Set.of();
        }

        String key = buildKey(tenantId);
        try {
            Set<String> principals = redisTemplate.opsForSet().members(key);
            return principals != null ? principals : Set.of();
        } catch (Exception e) {
            log.error("프린시펄 조회 실패: tenant={}", tenantId, e);
            return Set.of();
        }
    }

    @Override
    public void unregisterIfEmpty(String tenantId, String principalKey, boolean hasRemaining) {
        if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
            return;
        }

        if (hasRemaining) {
            log.debug("세션이 남아있어 등록 해제하지 않음: tenant={}, principal={}",
                tenantId, principalKey);
            return;
        }

        String key = buildKey(tenantId);
        try {
            Long removed = redisTemplate.opsForSet().remove(key, principalKey);

            if (removed != null && removed > 0) {
                log.debug("프린시펄 등록 해제: tenant={}, principal={}", tenantId, principalKey);

                // 세트가 비어있으면 키 삭제
                Long size = redisTemplate.opsForSet().size(key);
                if (size != null && size == 0) {
                    redisTemplate.delete(key);
                    log.debug("빈 프린시펄 세트 삭제: tenant={}", tenantId);
                }
            }
        } catch (Exception e) {
            log.error("프린시펄 등록 해제 실패: tenant={}, principal={}",
                tenantId, principalKey, e);
        }
    }

    /**
     * 특정 테넌트의 프린시펄 수를 반환합니다.
     *
     * @param tenantId 테넌트 ID
     * @return 프린시펄 수
     */
    public long countPrincipals(String tenantId) {
        if (!StringUtils.hasText(tenantId)) {
            return 0;
        }

        String key = buildKey(tenantId);
        try {
            Long size = redisTemplate.opsForSet().size(key);
            return size != null ? size : 0;
        } catch (Exception e) {
            log.error("프린시펄 수 조회 실패: tenant={}", tenantId, e);
            return 0;
        }
    }

    /**
     * 특정 프린시펄이 등록되어 있는지 확인합니다.
     *
     * @param tenantId 테넌트 ID
     * @param principalKey 프린시펄 키
     * @return 등록 여부
     */
    public boolean isRegistered(String tenantId, String principalKey) {
        if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
            return false;
        }

        String key = buildKey(tenantId);
        try {
            Boolean isMember = redisTemplate.opsForSet().isMember(key, principalKey);
            return Boolean.TRUE.equals(isMember);
        } catch (Exception e) {
            log.error("프린시펄 등록 확인 실패: tenant={}, principal={}",
                tenantId, principalKey, e);
            return false;
        }
    }

    /**
     * 모든 프린시펄을 삭제합니다 (테스트용).
     *
     * <p>주의: 프로덕션에서는 사용하지 마세요!</p>
     *
     * @param tenantId 테넌트 ID
     */
    public void clearAll(String tenantId) {
        if (!StringUtils.hasText(tenantId)) {
            return;
        }

        String key = buildKey(tenantId);
        try {
            redisTemplate.delete(key);
            log.warn("모든 프린시펄 삭제: tenant={}", tenantId);
        } catch (Exception e) {
            log.error("프린시펄 삭제 실패: tenant={}", tenantId, e);
        }
    }

    private String buildKey(String tenantId) {
        String normalizedTenant = normalizeTenant(tenantId);
        return KEY_PREFIX + normalizedTenant;
    }

    private String normalizeTenant(String tenantId) {
        return tenantId.trim().toLowerCase(Locale.ROOT);
    }
}

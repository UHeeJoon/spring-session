package multitenant.security.session;

import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.scripting.support.ResourceScriptSource;
import org.springframework.stereotype.Component;

/**
 * 원자적 세션 제한 처리기.
 *
 * <p>Redis Lua 스크립트를 사용하여 세션 제한을 원자적으로 확인하고
 * 필요한 경우 가장 오래된 세션을 제거합니다.</p>
 *
 * <h3>동작 방식</h3>
 * <ol>
 *   <li>현재 세션 수를 확인</li>
 *   <li>제한을 초과하면 가장 오래된 세션 제거</li>
 *   <li>현재 세션이 제한 초과의 원인이면 거부</li>
 * </ol>
 *
 * <h3>경쟁 상태 방지</h3>
 * <p>Lua 스크립트는 Redis에서 원자적으로 실행되므로 동시에 여러 요청이
 * 들어와도 세션 제한이 정확하게 적용됩니다.</p>
 *
 * @since Phase 2
 */
@Slf4j
@Component
public class AtomicSessionLimiter {

    private final StringRedisTemplate redisTemplate;
    private final DefaultRedisScript<Long> limitSessionScript;

    public AtomicSessionLimiter(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
        this.limitSessionScript = new DefaultRedisScript<>();
        this.limitSessionScript.setScriptSource(
            new ResourceScriptSource(new ClassPathResource("scripts/limit_sessions.lua"))
        );
        this.limitSessionScript.setResultType(Long.class);
    }

    /**
     * 세션 제한을 원자적으로 확인하고 적용합니다.
     *
     * @param indexKey 세션 인덱스 키 (예: "spring:session:index:...")
     * @param currentSessionId 현재 세션 ID
     * @param maxSessions 최대 세션 수
     * @return 제거된 세션 수 (0이면 제한 내, -1이면 현재 세션이 거부됨)
     */
    public SessionLimitResult enforceLimit(String indexKey, String currentSessionId, int maxSessions) {
        if (maxSessions <= 0) {
            return SessionLimitResult.allowed(0);
        }

        try {
            Long result = redisTemplate.execute(
                limitSessionScript,
                List.of(indexKey),  // KEYS[1]: 세션 인덱스 키
                String.valueOf(maxSessions),  // ARGV[1]: 최대 세션 수
                currentSessionId  // ARGV[2]: 현재 세션 ID
            );

            if (result == null) {
                log.warn("Lua 스크립트 실행 결과가 null: indexKey={}", indexKey);
                return SessionLimitResult.allowed(0);
            }

            if (result == -1) {
                log.info("세션 제한 초과로 현재 세션 거부: indexKey={}, maxSessions={}",
                    indexKey, maxSessions);
                return SessionLimitResult.denied();
            }

            if (result > 0) {
                log.info("세션 제한 적용: {}개 세션 제거됨, indexKey={}, maxSessions={}",
                    result, indexKey, maxSessions);
            }

            return SessionLimitResult.allowed(result.intValue());

        } catch (Exception e) {
            log.error("세션 제한 적용 실패: indexKey={}, maxSessions={}",
                indexKey, maxSessions, e);
            // 오류 시 허용 (fail-open)
            return SessionLimitResult.allowed(0);
        }
    }

    /**
     * 세션 제한 결과.
     */
    public static class SessionLimitResult {
        private final boolean allowed;
        private final int removedCount;

        private SessionLimitResult(boolean allowed, int removedCount) {
            this.allowed = allowed;
            this.removedCount = removedCount;
        }

        public static SessionLimitResult allowed(int removedCount) {
            return new SessionLimitResult(true, removedCount);
        }

        public static SessionLimitResult denied() {
            return new SessionLimitResult(false, 0);
        }

        public boolean isAllowed() {
            return allowed;
        }

        public int getRemovedCount() {
            return removedCount;
        }
    }
}

package multitenant.security.session;

import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * JDBC 기반 원자적 세션 제한 처리기.
 *
 * <p>Phase 3 개선: Redis 장애 시 JDBC fallback으로 세션 제한을 계속 적용합니다.
 * FOR UPDATE를 사용하여 동시성 문제를 방지하고 세션 제한을 원자적으로 처리합니다.</p>
 *
 * <h3>동작 방식</h3>
 * <ol>
 *   <li>FOR UPDATE로 사용자의 모든 세션을 잠금</li>
 *   <li>현재 세션 수 확인</li>
 *   <li>제한을 초과하면 가장 오래된 세션 제거</li>
 *   <li>트랜잭션 커밋으로 원자성 보장</li>
 * </ol>
 *
 * <h3>경쟁 상태 방지</h3>
 * <p>FOR UPDATE를 사용하여 동일 사용자의 세션에 대한 동시 접근을 직렬화합니다.
 * 다른 트랜잭션은 잠금이 해제될 때까지 대기하므로 세션 제한이 정확하게 적용됩니다.</p>
 *
 * <h3>성능 고려사항</h3>
 * <ul>
 *   <li>FOR UPDATE는 성능에 영향을 줄 수 있으므로 Redis가 우선 사용됩니다.</li>
 *   <li>Circuit Breaker가 OPEN 상태일 때만 사용됩니다.</li>
 *   <li>잠금 시간을 최소화하기 위해 트랜잭션을 짧게 유지합니다.</li>
 * </ul>
 *
 * @since Phase 3
 */
@Slf4j
@Component
public class JdbcSessionLimiter {

    private final JdbcTemplate jdbcTemplate;

    public JdbcSessionLimiter(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * JDBC를 사용하여 세션 제한을 원자적으로 확인하고 적용합니다.
     *
     * <p>FOR UPDATE를 사용하여 경쟁 상태를 방지하고
     * 세션 제한을 초과하는 경우 가장 오래된 세션을 제거합니다.</p>
     *
     * @param principalName 사용자명 (PRINCIPAL_NAME)
     * @param currentSessionId 현재 세션 ID
     * @param maxSessions 최대 세션 수
     * @return 세션 제한 결과
     */
    @Transactional
    public AtomicSessionLimiter.SessionLimitResult enforceLimit(
            String principalName, String currentSessionId, int maxSessions) {

        if (maxSessions <= 0) {
            return AtomicSessionLimiter.SessionLimitResult.allowed(0);
        }

        try {
            // 1. FOR UPDATE로 사용자의 모든 세션을 잠금 (경쟁 상태 방지)
            // EXPIRY_TIME > current_timestamp로 만료되지 않은 세션만 조회
            long currentTime = System.currentTimeMillis();

            List<String> sessionIds = jdbcTemplate.query(
                "SELECT PRIMARY_ID FROM SPRING_SESSION " +
                "WHERE PRINCIPAL_NAME = ? AND EXPIRY_TIME > ? " +
                "ORDER BY LAST_ACCESS_TIME ASC " +
                "FOR UPDATE",
                (rs, rowNum) -> rs.getString("PRIMARY_ID"),
                principalName,
                currentTime
            );

            if (sessionIds == null || sessionIds.isEmpty()) {
                // 세션이 없으면 허용
                log.trace("No existing sessions for principal: {}", principalName);
                return AtomicSessionLimiter.SessionLimitResult.allowed(0);
            }

            int currentCount = sessionIds.size();

            // 2. 세션 제한 확인
            if (currentCount < maxSessions) {
                // 제한 내이면 허용
                log.trace("Session count {} < limit {} for principal: {}",
                    currentCount, maxSessions, principalName);
                return AtomicSessionLimiter.SessionLimitResult.allowed(0);
            }

            // 3. 제한 초과 시 처리
            // 현재 세션이 이미 존재하는 세션 중 하나인지 확인
            boolean isExistingSession = sessionIds.stream()
                .anyMatch(id -> id.equals(currentSessionId));

            if (!isExistingSession) {
                // 현재 세션이 새로운 세션이면 가장 오래된 세션 제거
                int sessionsToRemove = (currentCount + 1) - maxSessions;
                List<String> sessionsToDelete = sessionIds.subList(0, sessionsToRemove);

                for (String sessionId : sessionsToDelete) {
                    deleteSession(sessionId);
                }

                log.info("Session limit enforced: removed {} old sessions for principal: {}, " +
                    "maxSessions: {}", sessionsToRemove, principalName, maxSessions);

                return AtomicSessionLimiter.SessionLimitResult.allowed(sessionsToRemove);

            } else {
                // 현재 세션이 기존 세션이면 허용 (갱신)
                log.trace("Existing session updated for principal: {}", principalName);
                return AtomicSessionLimiter.SessionLimitResult.allowed(0);
            }

        } catch (Exception e) {
            log.error("Failed to enforce session limit via JDBC for principal: {}, maxSessions: {}",
                principalName, maxSessions, e);
            // 오류 시 허용 (fail-open)
            return AtomicSessionLimiter.SessionLimitResult.allowed(0);
        }
    }

    /**
     * JDBC에서 세션을 삭제합니다.
     *
     * <p>SPRING_SESSION과 SPRING_SESSION_ATTRIBUTES 테이블에서 모두 삭제합니다.</p>
     */
    private void deleteSession(String primaryId) {
        try {
            // 1. 세션 속성 삭제
            jdbcTemplate.update(
                "DELETE FROM SPRING_SESSION_ATTRIBUTES WHERE SESSION_PRIMARY_ID = ?",
                primaryId
            );

            // 2. 세션 삭제
            int deleted = jdbcTemplate.update(
                "DELETE FROM SPRING_SESSION WHERE PRIMARY_ID = ?",
                primaryId
            );

            if (deleted > 0) {
                log.debug("Deleted session: {}", primaryId);
            }

        } catch (Exception e) {
            log.warn("Failed to delete session: {}", primaryId, e);
            // 삭제 실패는 무시 (세션이 이미 만료되었을 수 있음)
        }
    }
}

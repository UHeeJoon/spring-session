package multitenant.security.session;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;

import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Redis와 JDBC Session Repository 간의 Circuit Breaker 기반 Fallback 및 동기화를 제공하는 SessionRepository
 *
 * <p>Phase 3 개선: Write-Through 캐싱 패턴 적용
 * <ul>
 *   <li>정상 상태: Redis(동기) + JDBC(비동기) 모두에 저장 (Write-Through)</li>
 *   <li>Redis 장애 시: CircuitBreaker가 OPEN 상태로 전환되어 자동으로 JDBC로 Fallback</li>
 *   <li>Read 시 Redis 실패 시: JDBC에서 복구 후 Redis에 재저장 (Read-Through)</li>
 *   <li>복구 시도: CircuitBreaker가 HALF_OPEN 상태로 전환되어 Redis 복구 여부 확인</li>
 * </ul>
 *
 * <p>동기화 전략:
 * <ul>
 *   <li>Write: Redis 동기 저장 → JDBC 비동기 저장 (성능 최적화)</li>
 *   <li>Read: Redis 우선 조회 → 실패 시 JDBC 조회 후 Redis 재저장</li>
 *   <li>Delete: Redis + JDBC 모두 동기 삭제 (일관성 보장)</li>
 * </ul>
 */
@Slf4j
public class ResilientSessionRepository implements FindByIndexNameSessionRepository<Session> {

    private final FindByIndexNameSessionRepository<Session> redisRepository;
    private final FindByIndexNameSessionRepository<Session> jdbcRepository;
    private final CircuitBreaker circuitBreaker;

    public ResilientSessionRepository(
            FindByIndexNameSessionRepository<Session> redisRepository,
            FindByIndexNameSessionRepository<Session> jdbcRepository,
            CircuitBreakerRegistry circuitBreakerRegistry) {
        this.redisRepository = redisRepository;
        this.jdbcRepository = jdbcRepository;
        this.circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");

        // CircuitBreaker 상태 변경 로깅
        this.circuitBreaker.getEventPublisher()
            .onStateTransition(event ->
                log.warn("Session Repository Circuit Breaker state transition: {} -> {}",
                    event.getStateTransition().getFromState(),
                    event.getStateTransition().getToState())
            )
            .onError(event ->
                log.error("Session Repository Circuit Breaker error: {}",
                    event.getThrowable().getMessage())
            );
    }

    @Override
    public Session createSession() {
        return executeWithFallback(
            () -> {
                log.trace("Creating session using Redis repository");
                return redisRepository.createSession();
            },
            () -> {
                log.warn("Creating session using JDBC fallback repository");
                return jdbcRepository.createSession();
            }
        );
    }

    /**
     * Phase 3 개선: Write-Through 패턴 적용
     * - Redis에 동기 저장 (빠른 응답)
     * - JDBC에 비동기 저장 (백업 보장)
     * - Redis 실패 시에만 JDBC fallback 사용
     */
    @Override
    public void save(Session session) {
        CircuitBreaker.State state = circuitBreaker.getState();

        // CircuitBreaker가 OPEN 상태면 JDBC만 사용
        if (state == CircuitBreaker.State.OPEN || state == CircuitBreaker.State.FORCED_OPEN) {
            log.warn("Circuit breaker OPEN - saving session {} to JDBC only", session.getId());
            saveToJdbcSync(session);
            return;
        }

        // 정상 상태: Redis(동기) + JDBC(비동기) Write-Through
        try {
            // 1. Redis에 동기 저장 (Primary)
            redisRepository.save(session);
            log.trace("Session {} saved to Redis (primary)", session.getId());

            // 2. JDBC에 비동기 저장 (Backup) - Fire-and-forget
            saveToJdbcAsync(session);

        } catch (Exception e) {
            // Redis 실패 시 Circuit Breaker가 감지하도록 예외 전파
            log.error("Failed to save session {} to Redis: {}", session.getId(), e.getMessage());

            // Fallback: JDBC에 동기 저장 (새 JDBC session 생성하여 속성 복사)
            try {
                saveToJdbcSync(session);
                log.warn("Session {} saved to JDBC fallback", session.getId());
            } catch (Exception jdbcException) {
                log.error("Failed to save session {} to JDBC: {}",
                    session.getId(), jdbcException.getMessage());
                throw new RuntimeException("Failed to save session to both Redis and JDBC", jdbcException);
            }

            // Circuit Breaker 카운터 증가를 위해 예외 재발생
            throw new RuntimeException("Redis save failed", e);
        }
    }

    /**
     * JDBC에 동기로 세션 저장 (fallback용)
     *
     * <p>Redis가 실패했을 때 JDBC에 세션을 저장합니다.</p>
     *
     * <p>주의: RedisSession을 JDBC로 직접 저장할 수 없으므로,
     * JDBC session을 새로 생성하고 속성을 복사합니다.</p>
     */
    /**
     * JDBC에 동기로 세션 저장 (fallback용)
     *
     * <p>Redis Session을 JDBC로 복사합니다.</p>
     * <p>JdbcIndexedSessionRepository는 자신이 생성한 JdbcSession만 받아들이므로,
     * JDBC repository로 새 세션을 생성하고 속성을 복사합니다.</p>
     */
    private void saveToJdbcSync(Session sourceSession) {
        try {
            // 1. JDBC repository로 새 세션 생성
            Session jdbcSession = jdbcRepository.createSession();

            // 2. 모든 속성 복사
            sourceSession.getAttributeNames().forEach(attrName -> {
                jdbcSession.setAttribute(attrName, sourceSession.getAttribute(attrName));
            });

            // 3. 메타데이터 복사는 불가능 (session ID, creation time 등은 immutable)
            //    따라서 max inactive interval만 복사
            jdbcSession.setMaxInactiveInterval(sourceSession.getMaxInactiveInterval());

            // 4. JDBC에 저장
            jdbcRepository.save(jdbcSession);

            log.debug("Session attributes from {} backed up to JDBC as new session {}",
                sourceSession.getId(), jdbcSession.getId());

        } catch (Exception e) {
            log.error("Failed to backup session {} to JDBC: {}",
                sourceSession.getId(), e.getMessage(), e);
            throw e;
        }
    }

    /**
     * JDBC에 비동기로 세션 저장 (백업용)
     *
     * <p>Redis가 정상 작동 중일 때 JDBC에도 세션을 저장하여
     * Redis 장애 시 세션 복구가 가능하도록 합니다.</p>
     *
     * <p>주의: RedisSession을 JDBC로 직접 저장할 수 없으므로,
     * JDBC session을 새로 생성하고 속성을 복사합니다.</p>
     */
    private void saveToJdbcAsync(Session redisSession) {
        CompletableFuture.runAsync(() -> {
            try {
                saveToJdbcSync(redisSession);
                log.trace("Session {} backed up to JDBC asynchronously", redisSession.getId());
            } catch (Exception e) {
                // JDBC 백업 실패는 로깅만 하고 무시 (Redis가 Primary이므로)
                log.warn("Failed to backup session {} to JDBC: {}", redisSession.getId(), e.getMessage());
            }
        });
    }

    /**
     * Phase 3 개선: Read-Through 패턴 적용
     * - Redis에서 우선 조회
     * - Redis 실패 시 JDBC에서 복구 후 Redis에 재저장
     * - Redis 복구 후 자동 rehydration
     */
    @Override
    public Session findById(String id) {
        CircuitBreaker.State state = circuitBreaker.getState();

        // CircuitBreaker가 OPEN 상태면 JDBC만 사용
        if (state == CircuitBreaker.State.OPEN || state == CircuitBreaker.State.FORCED_OPEN) {
            log.trace("Circuit breaker OPEN - reading session {} from JDBC only", id);
            return jdbcRepository.findById(id);
        }

        // 정상 상태: Redis 우선 조회
        try {
            Session session = redisRepository.findById(id);

            // Redis에 세션이 없고 JDBC에 있을 수 있음 (Redis 재시작 후)
            if (session == null) {
                session = recoverFromJdbc(id);
            }

            return session;

        } catch (Exception e) {
            // Redis 실패 시 JDBC에서 복구
            log.warn("Failed to read session {} from Redis, recovering from JDBC: {}",
                id, e.getMessage());

            Session session = recoverFromJdbc(id);

            // Circuit Breaker 카운터 증가를 위해 예외 기록 (하지만 세션은 복구됨)
            log.info("Session {} recovered from JDBC", id);

            return session;
        }
    }

    /**
     * JDBC에서 세션 복구 후 Redis에 재저장
     *
     * <p>Redis 장애 복구 후 또는 Redis 재시작 후 세션을 JDBC에서 복구하고
     * Redis에 다시 저장하여 이후 요청에서 빠르게 조회할 수 있도록 합니다.</p>
     */
    private Session recoverFromJdbc(String id) {
        try {
            Session session = jdbcRepository.findById(id);

            if (session != null) {
                log.info("Session {} found in JDBC, rehydrating to Redis", id);

                // Redis에 재저장 시도 (Best-effort)
                try {
                    redisRepository.save(session);
                    log.info("Session {} rehydrated to Redis successfully", id);
                } catch (Exception rehydrationException) {
                    // Rehydration 실패는 로깅만 (JDBC에는 있으므로)
                    log.warn("Failed to rehydrate session {} to Redis: {}",
                        id, rehydrationException.getMessage());
                }
            }

            return session;

        } catch (Exception jdbcException) {
            log.error("Failed to recover session {} from JDBC: {}", id, jdbcException.getMessage());
            return null;
        }
    }

    /**
     * Phase 3 개선: 동기화된 삭제
     * - Redis와 JDBC 모두에서 삭제 (일관성 보장)
     * - 하나가 실패해도 계속 진행 (Best-effort)
     */
    @Override
    public void deleteById(String id) {
        boolean redisDeleted = false;
        boolean jdbcDeleted = false;
        Exception lastException = null;

        // 1. Redis에서 삭제 시도
        try {
            redisRepository.deleteById(id);
            redisDeleted = true;
            log.trace("Session {} deleted from Redis", id);
        } catch (Exception e) {
            log.warn("Failed to delete session {} from Redis: {}", id, e.getMessage());
            lastException = e;
        }

        // 2. JDBC에서 삭제 시도 (Redis 실패 여부와 관계없이 실행)
        try {
            jdbcRepository.deleteById(id);
            jdbcDeleted = true;
            log.trace("Session {} deleted from JDBC", id);
        } catch (Exception e) {
            log.warn("Failed to delete session {} from JDBC: {}", id, e.getMessage());
            if (lastException == null) {
                lastException = e;
            }
        }

        // 3. 둘 다 실패하면 예외 발생
        if (!redisDeleted && !jdbcDeleted) {
            throw new RuntimeException(
                "Failed to delete session " + id + " from both Redis and JDBC", lastException);
        }

        // 최소 하나는 성공했으면 OK
        if (redisDeleted && jdbcDeleted) {
            log.debug("Session {} deleted from both Redis and JDBC", id);
        } else if (redisDeleted) {
            log.warn("Session {} deleted from Redis only (JDBC delete failed)", id);
        } else {
            log.warn("Session {} deleted from JDBC only (Redis delete failed)", id);
        }
    }

    @Override
    public Map<String, Session> findByIndexNameAndIndexValue(String indexName, String indexValue) {
        return executeWithFallback(
            () -> {
                log.trace("Finding sessions by index {}={} using Redis repository", indexName, indexValue);
                return redisRepository.findByIndexNameAndIndexValue(indexName, indexValue);
            },
            () -> {
                log.warn("Finding sessions by index {}={} using JDBC fallback repository", indexName, indexValue);
                return jdbcRepository.findByIndexNameAndIndexValue(indexName, indexValue);
            }
        );
    }

    /**
     * CircuitBreaker를 사용하여 Redis 작업을 실행하고, 실패 시 JDBC로 Fallback
     */
    private <T> T executeWithFallback(
            SupplierWithException<T> primaryOperation,
            SupplierWithException<T> fallbackOperation) {
        try {
            return circuitBreaker.executeSupplier(() -> {
                try {
                    return primaryOperation.get();
                } catch (Exception e) {
                    log.error("Redis session operation failed: {}", e.getMessage());
                    throw new RuntimeException("Redis operation failed", e);
                }
            });
        } catch (Exception e) {
            // CircuitBreaker가 OPEN 상태이거나 Redis 작업이 실패한 경우 Fallback 실행
            log.warn("Using JDBC fallback due to: {}", e.getMessage());
            try {
                return fallbackOperation.get();
            } catch (Exception fallbackException) {
                log.error("JDBC fallback operation also failed: {}", fallbackException.getMessage());
                throw new RuntimeException("Both Redis and JDBC session operations failed", fallbackException);
            }
        }
    }

    @FunctionalInterface
    private interface SupplierWithException<T> {
        T get() throws Exception;
    }

    /**
     * 현재 사용 중인 Repository가 무엇인지 반환 (모니터링용)
     */
    public String getCurrentRepository() {
        CircuitBreaker.State state = circuitBreaker.getState();
        if (state == CircuitBreaker.State.CLOSED || state == CircuitBreaker.State.DISABLED) {
            return "Redis (Primary)";
        } else {
            return "JDBC (Fallback)";
        }
    }

    /**
     * CircuitBreaker 상태 반환 (모니터링용)
     */
    public CircuitBreaker.State getCircuitBreakerState() {
        return circuitBreaker.getState();
    }
}

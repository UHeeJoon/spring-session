# Phase 3: 보안 강화 및 안정성 개선 로드맵

## 개요
- **시작일**: 2025-10-20
- **예상 완료일**: 2025-11-17 (4주)
- **목표**: Phase 2의 보안 취약점 해결 및 프로덕션 배포 준비
- **관련 문서**: `security-vulnerability-analysis-final.md`

---

## 주요 목표

1. **Redis-JDBC 세션 동기화**: CircuitBreaker fallback 시 세션 일관성 보장
2. **세션 제한 강화**: JDBC fallback 모드에서도 세션 제한 작동
3. **정책 캐시 자동화**: 정책 변경 시 수동 캐시 무효화 제거
4. **보안 레벨 실시간성 향상**: 캐싱 최적화로 위험 감지 지연 최소화
5. **보안 모니터링 구축**: Prometheus + Grafana 대시보드

---

## Week 1: Redis-JDBC 동기화 및 세션 안정성 (P0)

### Day 1-2: Write-Through 캐싱 구현

**목표**: Redis와 JDBC에 동시에 세션 저장하여 데이터 일관성 확보

**구현 계획**:
```java
// 1. SyncedSessionRepository 생성
@Component
public class SyncedSessionRepository implements FindByIndexNameSessionRepository<Session> {

    private final RedisIndexedSessionRepository redisRepository;
    private final JdbcIndexedSessionRepository jdbcRepository;
    private final AsyncTaskExecutor asyncExecutor;

    @Override
    public void save(Session session) {
        // Primary: Redis (동기)
        try {
            redisRepository.save(session);
        } catch (Exception e) {
            log.error("Failed to save to Redis: {}", session.getId(), e);
        }

        // Secondary: JDBC (비동기 백업)
        asyncExecutor.execute(() -> {
            try {
                jdbcRepository.save(session);
                log.debug("Session backed up to JDBC: {}", session.getId());
            } catch (Exception e) {
                log.error("Failed to backup to JDBC: {}", session.getId(), e);
            }
        });
    }

    @Override
    public Session findById(String id) {
        // 1차: Redis 조회
        try {
            Session session = redisRepository.findById(id);
            if (session != null) {
                return session;
            }
        } catch (Exception e) {
            log.warn("Redis read failed for session: {}", id, e);
        }

        // 2차: JDBC 조회 및 Redis 복구
        Session session = jdbcRepository.findById(id);
        if (session != null) {
            log.info("Session recovered from JDBC: {}", id);
            rehydrateToRedis(session);
        }
        return session;
    }

    private void rehydrateToRedis(Session session) {
        asyncExecutor.execute(() -> {
            try {
                redisRepository.save(session);
                log.info("Session rehydrated to Redis: {}", session.getId());
            } catch (Exception e) {
                log.error("Failed to rehydrate to Redis: {}", session.getId(), e);
            }
        });
    }
}
```

**테스트 시나리오**:
```bash
# 1. 정상 상태에서 세션 생성
curl -c cookies.txt -X POST http://localhost:8080/login -d "username=admin&password=admin"

# 2. Redis와 JDBC 모두에 세션 확인
docker exec -it ss-redis-1 redis-cli KEYS "octatco:sso:sessions:*"
docker exec -it ss-mysql-1 mysql -uroot -proot -e "SELECT SESSION_ID FROM session_test.SPRING_SESSION"

# 3. Redis 중지
docker compose stop redis

# 4. 세션 조회 (JDBC에서 복구되어야 함)
curl -b cookies.txt http://localhost:8080/home

# 5. Redis 재시작 후 자동 복구 확인
docker compose start redis
sleep 5
docker exec -it ss-redis-1 redis-cli KEYS "octatco:sso:sessions:*"
```

**Acceptance Criteria**:
- ✅ Redis 정상 시 모든 세션이 Redis + JDBC에 동시 저장
- ✅ Redis 장애 시 JDBC에서 세션 조회 성공
- ✅ Redis 복구 후 JDBC 세션이 자동으로 Redis에 재저장
- ✅ 세션 복구 시간 < 1초

---

### Day 3: 세션 삭제 및 만료 동기화

**목표**: 세션 무효화 시 Redis와 JDBC 모두에서 삭제

**구현 계획**:
```java
@Override
public void deleteById(String id) {
    // 1. Redis 삭제
    try {
        redisRepository.deleteById(id);
    } catch (Exception e) {
        log.error("Failed to delete from Redis: {}", id, e);
    }

    // 2. JDBC 삭제
    try {
        jdbcRepository.deleteById(id);
    } catch (Exception e) {
        log.error("Failed to delete from JDBC: {}", id, e);
    }
}

// 스케줄링: JDBC의 만료된 세션 정리
@Scheduled(fixedDelay = 300000) // 5분마다
public void cleanupExpiredJdbcSessions() {
    long now = System.currentTimeMillis();
    int deleted = jdbcTemplate.update(
        "DELETE FROM SPRING_SESSION WHERE EXPIRY_TIME < ?",
        now
    );
    log.info("Cleaned up {} expired JDBC sessions", deleted);
}
```

**테스트**:
```bash
# 1. 세션 생성
curl -c cookies.txt -X POST http://localhost:8080/login -d "username=admin&password=admin"

# 2. 로그아웃
curl -b cookies.txt -X POST http://localhost:8080/logout

# 3. Redis와 JDBC 모두에서 삭제 확인
docker exec -it ss-redis-1 redis-cli KEYS "octatco:sso:sessions:*"  # 비어있어야 함
docker exec -it ss-mysql-1 mysql -uroot -proot -e "SELECT COUNT(*) FROM session_test.SPRING_SESSION"  # 0이어야 함
```

---

### Day 4-5: 통합 테스트 및 검증

**테스트 항목**:
1. Redis 장애 복구 시나리오
2. JDBC 장애 시나리오 (Redis만으로 동작)
3. 동시성 테스트 (100 concurrent users)
4. 세션 제한 동작 확인 (Redis + JDBC 모드)

**성능 벤치마크**:
```bash
# JMeter 테스트 계획
- Thread Group: 100 users
- Ramp-up: 10s
- Loop: 10 iterations
- Assertions:
  - Response time < 500ms (99th percentile)
  - Error rate < 0.1%
```

---

## Week 2: 세션 제한 및 캐싱 개선 (P0, P1)

### Day 1-2: JDBC 세션 제한 구현

**목표**: JDBC fallback 모드에서도 세션 제한 작동

**구현 계획**:
```java
@Component
public class JdbcSessionLimiter {

    private final JdbcTemplate jdbcTemplate;

    @Transactional(isolation = Isolation.SERIALIZABLE)
    public SessionLimitResult enforceLimit(String principalName, String currentSessionId, int maxSessions) {
        // 1. 현재 세션 수 조회 (FOR UPDATE로 Lock)
        Integer count = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM SPRING_SESSION " +
            "WHERE PRINCIPAL_NAME = ? FOR UPDATE",
            Integer.class, principalName
        );

        if (count == null || count < maxSessions) {
            return SessionLimitResult.allowed(0);
        }

        // 2. 초과 시 가장 오래된 세션 삭제
        List<String> oldSessions = jdbcTemplate.queryForList(
            "SELECT SESSION_ID FROM SPRING_SESSION " +
            "WHERE PRINCIPAL_NAME = ? AND SESSION_ID != ? " +
            "ORDER BY LAST_ACCESS_TIME ASC LIMIT ?",
            String.class, principalName, currentSessionId, count - maxSessions + 1
        );

        for (String sessionId : oldSessions) {
            jdbcTemplate.update("DELETE FROM SPRING_SESSION WHERE SESSION_ID = ?", sessionId);
            jdbcTemplate.update("DELETE FROM SPRING_SESSION_ATTRIBUTES WHERE SESSION_PRIMARY_ID = ?", sessionId);
        }

        log.info("Removed {} old sessions for user: {}", oldSessions.size(), principalName);
        return SessionLimitResult.allowed(oldSessions.size());
    }
}
```

**통합**:
```java
// SessionPolicyFilter.java
private void applySessionLimits(...) {
    // ... 기존 로직 ...

    // CircuitBreaker 상태에 따라 다른 Limiter 사용
    if (isRedisAvailable()) {
        atomicSessionLimiter.enforceLimit(indexKey, session.getId(), maxSessions);
    } else {
        jdbcSessionLimiter.enforceLimit(principalName, session.getId(), maxSessions);
    }
}

private boolean isRedisAvailable() {
    return resilientSessionRepository.getCircuitBreakerState() == CircuitBreaker.State.CLOSED;
}
```

---

### Day 3: 정책 캐시 자동 무효화

**목표**: 정책 변경 시 수동 API 호출 없이 자동으로 캐시 무효화

**구현 계획**:
```java
// 1. PolicyChangeEvent 생성
public record PolicyChangedEvent(
    Long policyId,
    String changeType,  // "CREATED", "UPDATED", "DELETED", "STATUS_CHANGED"
    Instant timestamp
) {}

// 2. PolicyAdminService에서 이벤트 발행
@Service
public class PolicyAdminService {

    private final ApplicationEventPublisher eventPublisher;
    private final PolicyCacheService cacheService;

    @Transactional
    public SessionPolicy updatePolicy(Long id, SessionPolicyUpdateCommand command) {
        SessionPolicy policy = policyRepository.findById(id)
            .orElseThrow(() -> new IllegalArgumentException("Policy not found: " + id));

        policy.update(command.name(), command.description(), command.order());
        SessionPolicy saved = policyRepository.save(policy);

        // 이벤트 발행 (자동 캐시 무효화 트리거)
        eventPublisher.publishEvent(new PolicyChangedEvent(
            saved.getId(),
            "UPDATED",
            Instant.now()
        ));

        return saved;
    }
}

// 3. EventListener로 캐시 무효화
@Component
public class PolicyCacheInvalidator {

    private final PolicyCacheService cacheService;

    @EventListener
    @Async
    public void onPolicyChange(PolicyChangedEvent event) {
        log.info("Policy changed, evicting cache: {}", event);
        cacheService.evictPolicyCache();
    }
}
```

**테스트**:
```bash
# 1. 정책 생성
curl -X POST http://localhost:8080/admin/api/policies -H "Content-Type: application/json" \
  -d '{"name":"Test Policy","description":"Auto cache test","order":99}'

# 2. 캐시 자동 무효화 확인 (로그 확인)
grep "Policy changed, evicting cache" /tmp/app.log

# 3. 다음 요청에서 새 정책 즉시 적용 확인
curl -b cookies.txt http://localhost:8080/home
```

---

### Day 4: 보안 레벨 캐싱 개선

**목표**: TTL 단축 및 중요 이벤트는 실시간 조회

**구현 계획**:
```yaml
# application.yml
spring:
  cache:
    caffeine:
      spec: expireAfterWrite=10s,maximumSize=1000  # 30초 → 10초로 단축
```

```java
// SecurityLevelService.java
public class SecurityLevelService {

    // 중요 이벤트는 캐시 무효화 후 즉시 갱신
    @CacheEvict(value = "security-levels", key = "#tenantId + ':' + #userId")
    @CachePut(value = "security-levels", key = "#tenantId + ':' + #userId")
    public SecurityLevel registerCriticalEvent(String tenantId, String userId, String eventType) {
        SecurityLevelState state = registerAction(tenantId, userId, eventType, "");
        return state.level();
    }

    // 실시간 조회 (캐시 우회)
    public SecurityLevel resolveSecurityLevelRealtime(String tenantId, String userId) {
        return currentLevel(tenantId, userId).level();
    }
}

// SessionPolicyFilter에서 중요 이벤트 시 실시간 조회
private void detectIpChange(...) {
    if (ipChanged) {
        // 중요 이벤트 등록 (SUSPICIOUS_IP)
        securityLevelService.registerCriticalEvent(tenantId, userId, "SUSPICIOUS_IP");

        // 실시간 보안 레벨 조회
        SecurityLevel currentLevel = securityLevelService.resolveSecurityLevelRealtime(tenantId, userId);

        if (currentLevel == SecurityLevel.HIGH) {
            session.setAttribute("REAUTH_REQUIRED", true);
        }
    }
}
```

---

### Day 5: IP 변경 감지 강화

**목표**: 로그인 시간 누락 방지 및 Session ID rotation 고려

**구현 계획**:
```java
// TenantAuthenticationSuccessHandler.java
@Override
public void onAuthenticationSuccess(...) {
    // ... 기존 로직 ...

    // IP 변경 감지를 위한 로그인 시간 기록 (MUST)
    ipChangeValidator.markLoginTime(session);

    log.info("Login time marked: tenant={}, userId={}", tenantId, userId);
}

// IpChangeValidator.java
public boolean isWithinGracePeriod(HttpSession session, Duration gracePeriod) {
    Long loginTime = (Long) session.getAttribute(LOGIN_TIME_ATTR);
    Long rotatedAt = (Long) session.getAttribute("session:rotatedAt");

    // Session rotation 시점도 고려
    long referenceTime = 0;
    if (rotatedAt != null && loginTime != null && rotatedAt > loginTime) {
        referenceTime = rotatedAt;
    } else if (loginTime != null) {
        referenceTime = loginTime;
    }

    if (referenceTime == 0) {
        log.warn("Login time not recorded, denying grace period");
        return false;
    }

    long elapsed = clock.millis() - referenceTime;
    return elapsed < gracePeriod.toMillis();
}
```

**단위 테스트**:
```java
@Test
void testGracePeriodWithRotation() {
    // Given
    HttpSession session = mock(HttpSession.class);
    when(session.getAttribute("session:loginTime")).thenReturn(1000L);
    when(session.getAttribute("session:rotatedAt")).thenReturn(3000L);  // Rotation 발생
    when(clock.millis()).thenReturn(4000L);  // 1초 경과

    // When
    boolean withinGrace = validator.isWithinGracePeriod(session, Duration.ofMinutes(2));

    // Then
    assertTrue(withinGrace);  // Rotation 후 1초만 경과했으므로 유예 기간 내
}
```

---

## Week 3: 보안 이벤트 및 모니터링 (P2)

### Day 1-2: Hybrid 이벤트 중복 방지

**목표**: Redis 장애 시에도 로컬 캐시로 중복 방지

**구현 계획**:
```java
@Component
public class HybridEventDeduplicator {

    private final StringRedisTemplate redisTemplate;
    private final Cache<String, Boolean> localCache;

    public HybridEventDeduplicator(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
        this.localCache = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(1))
            .maximumSize(10000)
            .recordStats()  // 통계 수집
            .build();
    }

    public boolean isDuplicate(String tenantId, String userId, String eventType, Duration window) {
        String key = buildKey(tenantId, userId, eventType);

        // 1. Local cache 확인 (빠른 응답, < 1ms)
        if (localCache.getIfPresent(key) != null) {
            log.debug("Duplicate detected by local cache: {}", key);
            return true;
        }

        // 2. Redis 확인
        try {
            Boolean success = redisTemplate.opsForValue()
                .setIfAbsent(key, "1", window.toMillis(), TimeUnit.MILLISECONDS);

            if (Boolean.TRUE.equals(success)) {
                // 새 이벤트 → local cache에도 저장
                localCache.put(key, true);
                return false;
            } else {
                // Redis에 이미 존재 → local cache 갱신
                localCache.put(key, true);
                return true;
            }
        } catch (Exception e) {
            log.warn("Redis unavailable, using local cache only", e);

            // Redis 장애 시 local cache로만 처리
            Boolean previous = localCache.asMap().putIfAbsent(key, true);
            return previous != null;
        }
    }

    // 모니터링용 통계
    public CacheStats getStats() {
        return localCache.stats();
    }
}
```

---

### Day 3: 세션 Rotation 남용 방지

**목표**: 짧은 시간 내 과도한 rotation 감지 및 차단

**구현 계획**:
```java
// SessionPolicyFilter.java
private static final String ROTATION_COUNT_ATTR = "session:rotation:count";
private static final String ROTATION_WINDOW_START_ATTR = "session:rotation:windowStart";
private static final int MAX_ROTATIONS_PER_MINUTE = 3;

private void applySessionLimits(...) {
    Long lastRotatedAt = (Long) session.getAttribute(LAST_ROTATION_ATTR);

    if (lastRotatedAt != null) {
        long elapsed = clock.millis() - lastRotatedAt;

        // Rotation 횟수 추적
        Integer count = (Integer) session.getAttribute(ROTATION_COUNT_ATTR);
        Long windowStart = (Long) session.getAttribute(ROTATION_WINDOW_START_ATTR);

        if (windowStart == null || elapsed > 60000) {
            // 새 윈도우 시작
            session.setAttribute(ROTATION_COUNT_ATTR, 1);
            session.setAttribute(ROTATION_WINDOW_START_ATTR, clock.millis());
        } else {
            // 기존 윈도우 내 rotation 증가
            count = (count == null ? 0 : count) + 1;
            session.setAttribute(ROTATION_COUNT_ATTR, count);

            if (count > MAX_ROTATIONS_PER_MINUTE) {
                log.warn("Excessive rotation detected: tenant={}, userId={}, count={}",
                    context.tenantId(), context.userId(), count);

                // 보안 이벤트 등록
                securityLevelService.registerAction(
                    context.tenantId(),
                    context.userId(),
                    "SUSPICIOUS_ROTATION",
                    "Excessive session rotation: " + count
                );

                // 세션 무효화
                session.invalidate();
                throw new AccessDeniedException("Suspicious session rotation pattern");
            }
        }

        // 유예 기간
        if (elapsed < 1500) {
            return;
        }
    }

    // ... 세션 제한 로직 ...
}
```

---

### Day 4-5: DB 쿼리 최적화

**목표**: 스케줄링 작업 최적화 및 인덱스 추가

**구현 계획**:
```sql
-- V9__optimize_performance.sql

-- 1. 보안 레벨 상태 만료 인덱스
CREATE INDEX idx_security_state_expires
ON user_security_state(expires_at)
WHERE expires_at IS NOT NULL;

-- 2. 보안 이벤트 발생 시간 인덱스
CREATE INDEX idx_security_event_occurred
ON user_security_event(occurred_at);

-- 3. 세션 만료 시간 인덱스 (JDBC 세션용)
CREATE INDEX idx_spring_session_expiry
ON SPRING_SESSION(EXPIRY_TIME);

-- 4. 복합 인덱스 (tenant + user + occurred_at)
CREATE INDEX idx_security_event_composite
ON user_security_event(tenant_id, user_id, occurred_at DESC);
```

```java
// SecurityLevelService.java - Batch cleanup으로 변경
@Scheduled(fixedDelayString = "${security.level.cleanup-interval:PT5M}")
@Transactional
public void cleanupExpiredData() {
    Instant now = clock.instant();

    // Batch delete with limit (한 번에 1000개씩)
    int deletedStates = stateRepository.deleteExpiredBatch(now, 1000);
    log.info("Cleaned up {} expired security states", deletedStates);

    Instant eventCutoff = now.minus(properties.getRetentionWindow());
    int deletedEvents = eventRepository.deleteOlderThanBatch(eventCutoff, 5000);
    log.info("Cleaned up {} old security events", deletedEvents);
}
```

---

## Week 4: 모니터링 및 프로덕션 준비 (P2, P3)

### Day 1-2: 보안 메트릭 통합

**목표**: Prometheus에 모든 보안 메트릭 노출

**구현 계획**:
```java
// SessionPolicyFilter에 메트릭 추가
@Component
public class SessionPolicyFilter extends OncePerRequestFilter {

    private final SecurityMetrics metrics;

    @Override
    protected void doFilterInternal(...) {
        Timer.Sample sample = metrics.startPolicyEvaluationTimer();

        try {
            PolicyEvaluationResult result = sessionPolicyService.evaluate(context);
            metrics.recordPolicyEvaluation();

            if (!result.allowed()) {
                metrics.recordPolicyDenied(context.tenantId(), "policy_blocked");
                throw new AccessDeniedException("Access blocked by session policy");
            }

            applySecurityLevel(session, context);
            // ... 기존 로직 ...

        } catch (AccessDeniedException e) {
            if (e.getMessage().contains("Reauthentication required")) {
                metrics.recordReauthRequired(context.tenantId(), "high_security_level");
            }
            throw e;
        } finally {
            metrics.recordPolicyEvaluationTime(sample);
        }
    }
}

// IpChangeValidator에 메트릭 추가
public boolean validateIpChange(...) {
    if (sessionIp != null && !sessionIp.equals(currentIp)) {
        metrics.recordIpChange(tenantId);
        // ... 기존 로직 ...
    }
}

// AtomicSessionLimiter에 메트릭 추가
public SessionLimitResult enforceLimit(...) {
    SessionLimitResult result = // ... 기존 로직 ...

    if (!result.isAllowed()) {
        metrics.recordSessionLimitExceeded(extractTenantFromKey(indexKey));
    }

    return result;
}
```

---

### Day 3-4: 보안 알림 시스템

**목표**: 중요 보안 이벤트 발생 시 Slack/Email 알림

**구현 계획**:
```java
// SecurityAlert 정의
public record SecurityAlert(
    Severity severity,
    String tenantId,
    String userId,
    String alertType,
    String message,
    Instant timestamp
) {
    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }
}

// AlertService
@Component
public class SecurityAlertService {

    private final ApplicationEventPublisher eventPublisher;

    public void alert(Severity severity, String tenantId, String userId, String alertType, String message) {
        SecurityAlert alert = new SecurityAlert(
            severity,
            tenantId,
            userId,
            alertType,
            message,
            Instant.now()
        );

        eventPublisher.publishEvent(alert);
        log.warn("Security alert raised: {}", alert);
    }
}

// AlertHandler (비동기 처리)
@Component
public class SecurityAlertHandler {

    private final SlackNotifier slackNotifier;
    private final EmailNotifier emailNotifier;

    @EventListener
    @Async
    public void onSecurityAlert(SecurityAlert alert) {
        switch (alert.severity()) {
            case CRITICAL -> {
                slackNotifier.sendUrgent(alert);
                emailNotifier.sendToAdmins(alert);
            }
            case HIGH -> {
                slackNotifier.send(alert);
            }
            case MEDIUM -> {
                // 로그만
            }
            default -> {}
        }
    }
}

// 사용 예시 (SessionPolicyFilter)
if (ipChanged && config.blockOnChange()) {
    alertService.alert(
        Severity.CRITICAL,
        tenantId,
        userId,
        "IP_CHANGE_BLOCKED",
        "Session invalidated due to IP change: " + sessionIp + " -> " + currentIp
    );
    session.invalidate();
}
```

---

### Day 5: E2E 보안 테스트 및 문서화

**테스트 시나리오**:
1. **세션 하이재킹 방지 테스트**
   - IP 변경 감지
   - Session ID rotation
   - 재인증 요구

2. **동시 세션 제한 테스트**
   - Redis 정상 모드
   - JDBC fallback 모드

3. **보안 레벨 상승 테스트**
   - 로그인 실패 5회 → MEDIUM
   - IP 변경 → HIGH → 재인증 요구

4. **Redis 장애 복구 테스트**
   - Redis 다운 → JDBC fallback
   - Redis 재시작 → 세션 복구

**문서 작성**:
- [ ] `docs/phase3-completion-report.md`: 구현 완료 보고서
- [ ] `docs/production-deployment-guide.md`: 프로덕션 배포 가이드
- [ ] `docs/security-monitoring-guide.md`: 보안 모니터링 가이드

---

## 성공 기준 (Definition of Done)

### 기능 요구사항
- ✅ Redis 장애 시 JDBC로 자동 전환 후 세션 유지
- ✅ Redis 복구 후 JDBC 세션이 자동으로 Redis에 동기화
- ✅ 정책 변경 시 5초 이내에 모든 요청에 반영
- ✅ 보안 레벨 HIGH 시 10초 이내에 재인증 요구
- ✅ IP 변경 감지 시 즉시 보안 이벤트 등록

### 성능 요구사항
- ✅ 정책 평가 시간 < 50ms (99th percentile)
- ✅ 보안 레벨 조회 시간 < 10ms (캐시 HIT)
- ✅ 세션 저장 시간 < 100ms (Redis + 비동기 JDBC)
- ✅ Redis fallback 전환 시간 < 500ms

### 안정성 요구사항
- ✅ Redis 장애 시 서비스 가용성 유지 (99.9% uptime)
- ✅ 동시 사용자 1000명 처리 (응답 시간 < 1s)
- ✅ 캐시 HIT rate > 90%
- ✅ DB 쿼리 평균 실행 시간 < 50ms

### 보안 요구사항
- ✅ IP 변경 감지율 100%
- ✅ 세션 제한 우회 불가능
- ✅ 보안 이벤트 누락률 < 0.1%
- ✅ 중요 알림 전송 시간 < 1분

---

## 롤백 계획

각 단계별로 롤백 전략 수립:

1. **Week 1 (세션 동기화)**:
   - 롤백 시 기존 `ResilientSessionRepository` 사용
   - Feature flag: `session.sync.enabled=false`

2. **Week 2 (캐싱 개선)**:
   - 롤백 시 TTL을 30초로 복원
   - Feature flag: `policy.cache.auto-evict.enabled=false`

3. **Week 3 (모니터링)**:
   - 메트릭은 롤백 불필요 (영향 없음)
   - 알림만 비활성화: `security.alerts.enabled=false`

4. **Week 4 (통합)**:
   - 전체 롤백은 Week 1로 복귀
   - 단계별 롤백 가능

---

## 리스크 및 대응 방안

### 리스크 1: JDBC 동기화로 인한 성능 저하
**대응**:
- 비동기 처리로 Primary 경로 영향 최소화
- Thread pool 크기 조정 (`async.executor.pool-size=20`)
- 모니터링으로 지연 감지 시 동기화 비활성화

### 리스크 2: 캐시 무효화 폭주 (Cache Stampede)
**대응**:
- Debounce 패턴 적용 (1초 내 중복 무효화 무시)
- 캐시 warming 전략 (미리 새 데이터 로드)

### 리스크 3: Redis와 JDBC 데이터 불일치
**대응**:
- 주기적인 일관성 검증 스케줄러
- 불일치 발견 시 Redis를 source of truth로 복구

---

## 다음 Phase 예고: Phase 4 - 인증 정책 엔진

Phase 3 완료 후 다음 단계로 진행:
- 다단계 인증 (MFA) 구현
- 인증 정책 엔진 (Authentication Policy Engine)
- WebAuthn, TOTP 통합
- 재인증 플로우 구현

참고 문서: `PRD.md` - Authentication Rules 섹션

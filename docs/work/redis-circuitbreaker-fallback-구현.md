# Redis CircuitBreaker Fallback 구현 보고서

## 작업 개요
Redis Session 장애 시 MySQL (JDBC)로 자동 Fallback하는 Resilience4j 기반 CircuitBreaker 구현

**작업 일자**: 2025-10-18
**작업자**: Claude Code
**작업 유형**: 신규 기능 구현

---

## 1. 작업 목표

Redis가 다운되거나 응답하지 않을 때 애플리케이션의 세션 관리가 중단되지 않도록 MySQL 기반 JDBC Session Repository로 자동 전환하여 가용성을 확보한다.

### 요구사항
1. Redis Session Storage가 정상일 때는 Redis 사용
2. Redis 장애 감지 시 자동으로 MySQL (JDBC) Session으로 전환
3. Redis 복구 시 자동으로 다시 Redis로 전환
4. CircuitBreaker 상태 모니터링 API 제공
5. 설정 가능한 장애 감지 임계값 (failure rate, sliding window 등)

---

## 2. 구현 내용

### 2.1 의존성 추가

#### `session-management/build.gradle`
```gradle
// Resilience4j for Circuit Breaker
api 'io.github.resilience4j:resilience4j-spring-boot3:2.2.0'
api 'io.github.resilience4j:resilience4j-circuitbreaker:2.2.0'
api 'io.github.resilience4j:resilience4j-micrometer:2.2.0'

// Spring Session JDBC (Fallback)
api 'org.springframework.session:spring-session-jdbc'
```

### 2.2 데이터베이스 마이그레이션

#### `V8__jdbc_session_tables.sql`
MySQL 기반 Session 저장을 위한 테이블 생성:
- `SPRING_SESSION`: 세션 메타데이터
- `SPRING_SESSION_ATTRIBUTES`: 세션 속성 데이터

```sql
CREATE TABLE IF NOT EXISTS SPRING_SESSION (
    PRIMARY_ID CHAR(36) NOT NULL,
    SESSION_ID CHAR(36) NOT NULL,
    CREATION_TIME BIGINT NOT NULL,
    LAST_ACCESS_TIME BIGINT NOT NULL,
    MAX_INACTIVE_INTERVAL INT NOT NULL,
    EXPIRY_TIME BIGINT NOT NULL,
    PRINCIPAL_NAME VARCHAR(100),
    CONSTRAINT SPRING_SESSION_PK PRIMARY KEY (PRIMARY_ID)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE UNIQUE INDEX SPRING_SESSION_IX1 ON SPRING_SESSION (SESSION_ID);
CREATE INDEX SPRING_SESSION_IX2 ON SPRING_SESSION (EXPIRY_TIME);
CREATE INDEX SPRING_SESSION_IX3 ON SPRING_SESSION (PRINCIPAL_NAME);

CREATE TABLE IF NOT EXISTS SPRING_SESSION_ATTRIBUTES (
    SESSION_PRIMARY_ID CHAR(36) NOT NULL,
    ATTRIBUTE_NAME VARCHAR(200) NOT NULL,
    ATTRIBUTE_BYTES BLOB NOT NULL,
    CONSTRAINT SPRING_SESSION_ATTRIBUTES_PK PRIMARY KEY (SESSION_PRIMARY_ID, ATTRIBUTE_NAME),
    CONSTRAINT SPRING_SESSION_ATTRIBUTES_FK FOREIGN KEY (SESSION_PRIMARY_ID)
      REFERENCES SPRING_SESSION(PRIMARY_ID) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

### 2.3 CircuitBreaker 설정

#### `application.yml`
```yaml
resilience4j:
  circuitbreaker:
    configs:
      default:
        registerHealthIndicator: true
        slidingWindowSize: 10
        minimumNumberOfCalls: 5
        permittedNumberOfCallsInHalfOpenState: 3
        automaticTransitionFromOpenToHalfOpenEnabled: true
        waitDurationInOpenState: 10s
        failureRateThreshold: 50
        slowCallRateThreshold: 100
        slowCallDurationThreshold: 3s
    instances:
      redisSession:
        baseConfig: default
        slidingWindowSize: 20
        minimumNumberOfCalls: 10
        waitDurationInOpenState: 30s
        failureRateThreshold: 60

management:
  endpoints:
    web:
      exposure:
        include: health,info,metrics,prometheus,circuitbreakers,circuitbreakerevents
  health:
    circuitbreakers:
      enabled: true
```

### 2.4 ResilientSessionRepository 구현

#### `ResilientSessionRepository.java`
```java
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

    // createSession, save, findById, deleteById, findByIndexNameAndIndexValue
    // 모두 executeWithFallback()을 사용하여 Redis 실패 시 JDBC로 Fallback
}
```

**핵심 로직**:
- `executeWithFallback()`: CircuitBreaker로 Redis 작업 실행, 실패 시 자동으로 JDBC 호출
- 상태 전환 및 오류 이벤트 로깅

### 2.5 JDBC SessionRepository 설정

#### `JdbcSessionConfig.java`
```java
@Configuration
public class JdbcSessionConfig {

    @Bean(name = "jdbcSessionRepository")
    public FindByIndexNameSessionRepository<Session> jdbcSessionRepository(
            JdbcTemplate jdbcTemplate,
            TransactionOperations transactionOperations,
            @Qualifier("springSessionConversionService") ConversionService conversionService) {

        JdbcIndexedSessionRepository repository = new JdbcIndexedSessionRepository(
            jdbcTemplate,
            transactionOperations
        );

        repository.setConversionService(conversionService);
        repository.setTableName("SPRING_SESSION");
        repository.setSessionIdGenerator(() -> UUID.randomUUID().toString());
        repository.setDefaultMaxInactiveInterval(1800); // 30분

        return (FindByIndexNameSessionRepository<Session>)
               (FindByIndexNameSessionRepository<?>) repository;
    }
}
```

### 2.6 Session Configuration 업데이트

#### `MultiTenantSessionConfig.java`
```java
@Bean(name = "redisSessionRepository")
public RedisIndexedSessionRepository redisSessionRepository(
    RedisOperations<String, Object> sessionRedisOperations) {
    RedisIndexedSessionRepository repository =
        new RedisIndexedSessionRepository(sessionRedisOperations);

    repository.setRedisKeyNamespace("octatco:sso");
    repository.setFlushMode(FlushMode.IMMEDIATE);
    repository.setDefaultMaxInactiveInterval(Duration.ofSeconds(1800));
    repository.setSessionIdGenerator(() -> UUID.randomUUID().toString());
    return repository;
}

@Bean
@Primary
public FindByIndexNameSessionRepository<Session> sessionRepository(
    @Qualifier("redisSessionRepository") RedisIndexedSessionRepository redisRepository,
    @Qualifier("jdbcSessionRepository") FindByIndexNameSessionRepository<Session> jdbcRepository,
    CircuitBreakerRegistry circuitBreakerRegistry) {

    @SuppressWarnings("unchecked")
    FindByIndexNameSessionRepository<Session> redisRepo =
        (FindByIndexNameSessionRepository<Session>)
        (FindByIndexNameSessionRepository<?>) redisRepository;

    return new ResilientSessionRepository(redisRepo, jdbcRepository, circuitBreakerRegistry);
}
```

### 2.7 모니터링 API

#### `SessionHealthController.java`
```java
@RestController
@RequestMapping("/admin/session")
public class SessionHealthController {

    @GetMapping("/circuit-breaker/status")
    public ResponseEntity<Map<String, Object>> getCircuitBreakerStatus() {
        CircuitBreaker circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");

        Map<String, Object> status = Map.of(
            "state", circuitBreaker.getState().toString(),
            "currentRepository", resilientSessionRepository.getCurrentRepository(),
            "metrics", Map.of(
                "failureRate", circuitBreaker.getMetrics().getFailureRate(),
                "numberOfSuccessfulCalls", circuitBreaker.getMetrics().getNumberOfSuccessfulCalls(),
                "numberOfFailedCalls", circuitBreaker.getMetrics().getNumberOfFailedCalls(),
                "numberOfNotPermittedCalls", circuitBreaker.getMetrics().getNumberOfNotPermittedCalls()
            )
        );

        return ResponseEntity.ok(status);
    }

    @GetMapping("/repository/current")
    public ResponseEntity<Map<String, String>> getCurrentRepository() {
        return ResponseEntity.ok(Map.of(
            "currentRepository", resilientSessionRepository.getCurrentRepository(),
            "circuitBreakerState", resilientSessionRepository.getCircuitBreakerState().toString()
        ));
    }

    // 테스트용: OPEN, CLOSE, HALF_OPEN 수동 전환 API
}
```

---

## 3. 동작 방식

### 3.1 정상 상태 (CircuitBreaker CLOSED)
```
User Request → ResilientSessionRepository
                → executeWithFallback()
                  → CircuitBreaker.executeSupplier()
                    → Redis Session Repository ✓
                      → Response
```

### 3.2 Redis 장애 발생 (CircuitBreaker OPEN)
```
User Request → ResilientSessionRepository
                → executeWithFallback()
                  → CircuitBreaker.executeSupplier()
                    → Redis Session Repository ✗ (실패 감지)
                      → Fallback 실행
                        → JDBC Session Repository ✓
                          → Response

※ failureRateThreshold(60%) 초과 시 CircuitBreaker OPEN
```

### 3.3 복구 시도 (CircuitBreaker HALF_OPEN)
```
waitDurationInOpenState(30s) 후 자동 전환

User Request → ResilientSessionRepository
                → executeWithFallback()
                  → CircuitBreaker.executeSupplier()
                    → Redis Session Repository (재시도)
                      ✓ 성공 → CircuitBreaker CLOSED (복구)
                      ✗ 실패 → CircuitBreaker OPEN (다시 열림)
```

---

## 4. 테스트 방법

### 4.1 정상 동작 확인
```bash
# 애플리케이션 시작
./gradlew bootRun

# CircuitBreaker 상태 확인
curl http://localhost:8080/admin/session/circuit-breaker/status

# 현재 사용 중인 Repository 확인
curl http://localhost:8080/admin/session/repository/current
```

**예상 결과**:
```json
{
  "currentRepository": "Redis (Primary)",
  "circuitBreakerState": "CLOSED"
}
```

### 4.2 Redis 장애 시뮬레이션
```bash
# Redis 중지
docker compose stop redis

# 세션 생성 시도 (여러 번 실행하여 failureRateThreshold 도달)
curl -X POST http://localhost:8080/login -d "username=test&password=test"

# CircuitBreaker 상태 확인
curl http://localhost:8080/admin/session/circuit-breaker/status
```

**예상 결과**:
```json
{
  "state": "OPEN",
  "currentRepository": "JDBC (Fallback)",
  "metrics": {
    "failureRate": 100.0,
    "numberOfFailedCalls": 10
  }
}
```

### 4.3 Redis 복구 확인
```bash
# Redis 재시작
docker compose start redis

# 30초 대기 (waitDurationInOpenState)
sleep 30

# CircuitBreaker 상태 확인
curl http://localhost:8080/admin/session/circuit-breaker/status
```

**예상 결과**:
```json
{
  "state": "CLOSED",
  "currentRepository": "Redis (Primary)"
}
```

### 4.4 수동 테스트 (선택적)
```bash
# CircuitBreaker 강제 OPEN
curl http://localhost:8080/admin/session/circuit-breaker/open

# CircuitBreaker 강제 CLOSE
curl http://localhost:8080/admin/session/circuit-breaker/close
```

---

## 5. 설정 파라미터

| 파라미터 | 값 | 설명 |
|---------|---|------|
| `slidingWindowSize` | 20 | 최근 20개 호출을 평가 |
| `minimumNumberOfCalls` | 10 | 최소 10번 호출 후 평가 시작 |
| `failureRateThreshold` | 60 | 실패율 60% 이상 시 OPEN |
| `waitDurationInOpenState` | 30s | OPEN 상태 30초 유지 후 HALF_OPEN |
| `slowCallDurationThreshold` | 3s | 3초 이상 걸리면 slow call |
| `slowCallRateThreshold` | 100 | slow call 100% 시 OPEN |

---

## 6. 모니터링

### 6.1 Spring Boot Actuator Endpoints
```
GET /actuator/health
GET /actuator/metrics
GET /actuator/circuitbreakers
GET /actuator/circuitbreakerevents
```

### 6.2 Prometheus Metrics
```
resilience4j_circuitbreaker_state{name="redisSession"}
resilience4j_circuitbreaker_failure_rate{name="redisSession"}
resilience4j_circuitbreaker_calls_total{name="redisSession",kind="failed"}
resilience4j_circuitbreaker_calls_total{name="redisSession",kind="successful"}
```

---

## 7. 주의사항 및 제한사항

### 7.1 세션 불일치
- Redis와 JDBC는 별도의 저장소이므로 Fallback 시 기존 Redis 세션은 접근 불가
- Redis 복구 후에도 JDBC에 저장된 세션은 별도로 존재
- **권장**: 세션 타임아웃을 짧게 설정하여 불일치 최소화

### 7.2 성능 차이
- JDBC Session은 Redis보다 느림
- 대용량 트래픽 환경에서는 데이터베이스 부하 고려 필요

### 7.3 트랜잭션
- JDBC Session은 트랜잭션 기반이므로 성능 오버헤드 존재
- Connection pool 크기 조정 필요

### 7.4 동시성
- Redis는 atomic 연산을 보장하지만, JDBC는 Lock 필요
- 동시 접근이 많은 경우 Dead lock 가능성

---

## 8. 트러블슈팅

### 8.1 빌드 오류
**문제**: `RedisIndexedSessionRepository cannot be converted to FindByIndexNameSessionRepository`

**해결**:
```java
@SuppressWarnings("unchecked")
FindByIndexNameSessionRepository<Session> redisRepo =
    (FindByIndexNameSessionRepository<Session>)
    (FindByIndexNameSessionRepository<?>) redisRepository;
```

### 8.2 CircuitBreaker 설정 파싱 오류
**문제**: `Could not bind properties to 'CircuitBreakerProperties'`

**해결**:
- application.yml에서 kebab-case 대신 camelCase 사용
- `register-health-indicator` → `registerHealthIndicator`
- `sliding-window-size` → `slidingWindowSize`

### 8.3 V8 Migration SQL 오류
**문제**: `You have an error in your SQL syntax... 'IF NOT EXISTS SPRING_SESSION_IX1'`

**해결**:
- MySQL은 `CREATE INDEX IF NOT EXISTS` 미지원
- `IF NOT EXISTS` 구문 제거

---

## 9. 향후 개선 사항

1. **세션 동기화**: Redis와 JDBC 간 세션 복제
2. **Sticky Session**: 같은 사용자는 같은 저장소 사용
3. **Graceful Degradation**: Fallback 시 read-only 모드
4. **Alert**: CircuitBreaker OPEN 시 알림 발송
5. **자동 복구 검증**: Health check로 Redis 복구 여부 확인

---

## 10. 결론

Resilience4j CircuitBreaker 패턴을 사용하여 Redis Session Storage의 장애 시 MySQL JDBC로 자동 Fallback하는 고가용성 세션 관리 시스템을 구축했습니다.

### 주요 성과
✅ Redis 장애 시 자동 Fallback으로 서비스 중단 방지
✅ CircuitBreaker를 통한 장애 감지 및 자동 복구
✅ 모니터링 API로 실시간 상태 확인 가능
✅ 설정 기반 임계값 조정으로 유연한 운영

### 기대 효과
- **가용성 향상**: Redis 장애에도 세션 서비스 지속
- **빠른 복구**: 자동 HALF_OPEN 전환으로 수동 개입 불필요
- **운영 편의성**: 실시간 모니터링 및 수동 제어 API 제공

---

**작성일**: 2025-10-18
**최종 검토**: Claude Code

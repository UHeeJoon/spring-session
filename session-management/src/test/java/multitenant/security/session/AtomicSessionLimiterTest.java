package multitenant.security.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import multitenant.security.session.AtomicSessionLimiter.SessionLimitResult;
import multitenant.security.testconfig.AbstractIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.annotation.DirtiesContext;

/**
 * AtomicSessionLimiter 통합 테스트.
 *
 * <p>Testcontainers Redis에서 Lua 스크립트 기반 원자적 세션 제한 동작을 검증합니다.</p>
 *
 * @since Phase 2
 */
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class AtomicSessionLimiterTest extends AbstractIntegrationTest {

    @Autowired
    private AtomicSessionLimiter sessionLimiter;

    @Autowired
    private StringRedisTemplate redisTemplate;

    private static final String TEST_INDEX_PREFIX = "spring:session:index:PRINCIPAL_NAME_INDEX_NAME:";
    private static final String TEST_SESSION_PREFIX = "spring:session:sessions:";

    @BeforeEach
    void setUp() {
        cleanupRedis();
    }

    @AfterEach
    void tearDown() {
        cleanupRedis();
    }

    private void cleanupRedis() {
        Set<String> indexKeys = redisTemplate.keys(TEST_INDEX_PREFIX + "*");
        Set<String> sessionKeys = redisTemplate.keys(TEST_SESSION_PREFIX + "*");

        if (indexKeys != null && !indexKeys.isEmpty()) {
            redisTemplate.delete(indexKeys);
        }
        if (sessionKeys != null && !sessionKeys.isEmpty()) {
            redisTemplate.delete(sessionKeys);
        }
    }

    @Test
    void 세션이_없을_때_제한_확인() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        String sessionId = "new-session-1";

        // when
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, sessionId, 3);

        // then
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void 제한_이내일_때_허용() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        createTestSessions(indexKey, 2);

        // when
        String newSessionId = "new-session";
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 3);

        // then
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void 제한_초과_시_가장_오래된_세션_제거() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        List<String> oldSessions = createTestSessions(indexKey, 3);

        // 첫 번째 세션이 가장 오래됨
        String oldestSessionId = oldSessions.get(0);

        // when: 4번째 세션 추가 (maxSessions=3)
        String newSessionId = "new-session";
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 3);

        // then
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(1);

        // 가장 오래된 세션이 제거되었는지 확인
        Boolean exists = redisTemplate.hasKey(TEST_SESSION_PREFIX + oldestSessionId);
        assertThat(exists).isFalse();
    }

    @Test
    void 여러_세션_초과_시_모두_제거() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        createTestSessions(indexKey, 5);

        // when: maxSessions=2로 제한
        String newSessionId = "new-session";
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 2);

        // then: 4개 제거되어야 함 (5개 기존 + 1개 신규 - 2개 허용 = 4개 제거)
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(4);
    }

    @Test
    void 현재_세션이_이미_등록된_경우() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        List<String> sessions = createTestSessions(indexKey, 3);
        String existingSessionId = sessions.get(1);

        // when: 이미 등록된 세션으로 다시 요청
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, existingSessionId, 3);

        // then: 제거 없이 허용
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void maxSessions_0이면_제한_없음() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        createTestSessions(indexKey, 10);

        // when
        String newSessionId = "new-session";
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 0);

        // then
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void 존재하지_않는_세션_데이터_자동_정리() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        String sessionId1 = "session-1";
        String sessionId2 = "session-2";

        // 인덱스에만 추가하고 실제 세션 데이터는 없음
        redisTemplate.opsForSet().add(indexKey, sessionId1);
        redisTemplate.opsForSet().add(indexKey, sessionId2);

        // when: 새 세션 추가
        String newSessionId = "new-session";
        createTestSession(newSessionId, Instant.now().toEpochMilli());

        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 1);

        // then: 유령 세션이 자동 정리되어 제거 카운트가 0
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void 동시_세션_생성_10개_요청_원자성_보장() throws Exception {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:alice";
        int maxSessions = 3;
        int concurrentRequests = 10;

        // when: 10개의 동시 요청
        ExecutorService executor = Executors.newFixedThreadPool(concurrentRequests);
        CountDownLatch latch = new CountDownLatch(concurrentRequests);
        List<SessionLimitResult> results = new ArrayList<>();
        AtomicInteger allowedCount = new AtomicInteger(0);

        for (int i = 0; i < concurrentRequests; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    String sessionId = "concurrent-session-" + index;
                    createTestSession(sessionId, System.currentTimeMillis() + index);

                    SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, sessionId, maxSessions);
                    synchronized (results) {
                        results.add(result);
                        if (result.isAllowed()) {
                            allowedCount.incrementAndGet();
                        }
                    }
                } finally {
                    latch.countDown();
                }
            });
        }

        boolean finished = latch.await(10, TimeUnit.SECONDS);
        executor.shutdown();

        // then
        assertThat(finished).isTrue();
        assertThat(allowedCount.get()).isEqualTo(maxSessions);

        // 최종적으로 maxSessions 개수만 인덱스에 존재
        Set<String> finalSessions = redisTemplate.opsForSet().members(indexKey);
        assertThat(finalSessions).hasSize(maxSessions);
    }

    @Test
    void lastAccessedTime_기준으로_정렬_제거() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        long now = System.currentTimeMillis();

        String oldestSessionId = "session-oldest";
        String middleSessionId = "session-middle";
        String newestSessionId = "session-newest";

        createTestSession(oldestSessionId, now - 1000);
        createTestSession(middleSessionId, now - 500);
        createTestSession(newestSessionId, now - 100);

        redisTemplate.opsForSet().add(indexKey, oldestSessionId);
        redisTemplate.opsForSet().add(indexKey, middleSessionId);
        redisTemplate.opsForSet().add(indexKey, newestSessionId);

        // when: maxSessions=2
        String newSessionId = "new-session";
        createTestSession(newSessionId, now);

        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, 2);

        // then: 가장 오래된 2개가 제거되어야 함
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(2);

        // oldest와 middle이 제거됨
        assertThat(redisTemplate.hasKey(TEST_SESSION_PREFIX + oldestSessionId)).isFalse();
        assertThat(redisTemplate.hasKey(TEST_SESSION_PREFIX + middleSessionId)).isFalse();
        assertThat(redisTemplate.hasKey(TEST_SESSION_PREFIX + newestSessionId)).isTrue();
    }

    @Test
    void 음수_maxSessions_처리() {
        // given
        String indexKey = TEST_INDEX_PREFIX + "tenant1:user1";
        createTestSessions(indexKey, 5);

        // when: 음수 제한 (잘못된 설정)
        String newSessionId = "new-session";
        SessionLimitResult result = sessionLimiter.enforceLimit(indexKey, newSessionId, -1);

        // then: 제한 없이 허용
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void 빈_인덱스_키_처리() {
        // when
        SessionLimitResult result = sessionLimiter.enforceLimit("", "session-id", 3);

        // then: 정상 처리 (Redis 키가 비어있을 뿐)
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    // 헬퍼 메서드

    private List<String> createTestSessions(String indexKey, int count) {
        List<String> sessionIds = new ArrayList<>();
        long baseTime = System.currentTimeMillis();

        for (int i = 0; i < count; i++) {
            String sessionId = "test-session-" + i + "-" + UUID.randomUUID();
            long lastAccessedTime = baseTime - (count - i) * 1000; // 역순으로 오래된 시간
            createTestSession(sessionId, lastAccessedTime);

            redisTemplate.opsForSet().add(indexKey, sessionId);
            sessionIds.add(sessionId);
        }

        return sessionIds;
    }

    private void createTestSession(String sessionId, long lastAccessedTime) {
        String sessionKey = TEST_SESSION_PREFIX + sessionId;
        Map<String, String> sessionData = new HashMap<>();
        sessionData.put("lastAccessedTime", String.valueOf(lastAccessedTime));
        sessionData.put("creationTime", String.valueOf(System.currentTimeMillis()));
        sessionData.put("maxInactiveInterval", "1800");

        redisTemplate.opsForHash().putAll(sessionKey, sessionData);
        redisTemplate.expire(sessionKey, 30, TimeUnit.MINUTES);
    }
}

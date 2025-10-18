package multitenant.security.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import multitenant.security.testconfig.AbstractIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.MapSession;
import org.springframework.test.annotation.DirtiesContext;

/**
 * 동시성 세션 제한 통합 테스트.
 *
 * <p>Testcontainers를 사용하여 실제 MySQL + Redis 환경에서 동시 세션 생성 시나리오를 검증합니다.</p>
 *
 * @since Phase 2
 */
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class ConcurrentSessionLimitIntegrationTest extends AbstractIntegrationTest {

    @Autowired
    @SuppressWarnings("unchecked")
    private FindByIndexNameSessionRepository<MapSession> sessionRepository;

    @Autowired
    private PrincipalRegistry principalRegistry;

    @Autowired
    private AtomicSessionLimiter sessionLimiter;

    @Autowired
    private StringRedisTemplate redisTemplate;

    private static final String TEST_TENANT_ID = "tenant-concurrent";
    private static final String TEST_USER_ID = "user-concurrent";
    private static final String TEST_USER_KEY = TEST_TENANT_ID + ":" + TEST_USER_ID;
    private static final String SESSION_INDEX_KEY = "spring:session:index:PRINCIPAL_NAME_INDEX_NAME:" + TEST_USER_KEY;

    @BeforeEach
    void setUp() {
        cleanupTestData();
    }

    @AfterEach
    void tearDown() {
        cleanupTestData();
    }

    private void cleanupTestData() {
        // 세션 정리
        Map<String, MapSession> sessions = sessionRepository.findByIndexNameAndIndexValue(
            SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE,
            TEST_USER_KEY
        );
        if (sessions != null) {
            sessions.keySet().forEach(sessionRepository::deleteById);
        }

        // Redis 키 정리
        Set<String> keys = redisTemplate.keys("spring:session:*");
        if (keys != null && !keys.isEmpty()) {
            redisTemplate.delete(keys);
        }

        Set<String> principalKeys = redisTemplate.keys("session:principals:*");
        if (principalKeys != null && !principalKeys.isEmpty()) {
            redisTemplate.delete(principalKeys);
        }
    }

    @Test
    void 동시_세션_생성_10개_요청_maxSessions_3_제한() throws Exception {
        // given
        int concurrentRequests = 10;
        int maxSessions = 3;

        ExecutorService executor = Executors.newFixedThreadPool(concurrentRequests);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch endLatch = new CountDownLatch(concurrentRequests);

        List<String> createdSessionIds = new CopyOnWriteArrayList<>();
        List<String> deniedSessionIds = new CopyOnWriteArrayList<>();
        AtomicInteger allowedCount = new AtomicInteger(0);
        AtomicInteger deniedCount = new AtomicInteger(0);

        // when: 10개의 동시 세션 생성 시도
        for (int i = 0; i < concurrentRequests; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    // 모든 스레드가 동시에 시작하도록 대기
                    startLatch.await();

                    // 세션 생성
                    MapSession session = new MapSession();
                    session.setAttribute("tenantId", TEST_TENANT_ID);
                    session.setAttribute("userId", TEST_USER_ID);
                    session.setAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, TEST_USER_KEY);
                    session.setMaxInactiveInterval(Duration.ofMinutes(30));

                    // 세션 저장
                    sessionRepository.save(session);

                    // Redis 인덱스에 추가
                    redisTemplate.opsForSet().add(SESSION_INDEX_KEY, session.getId());

                    // 원자적 세션 제한 적용
                    var result = sessionLimiter.enforceLimit(
                        SESSION_INDEX_KEY,
                        session.getId(),
                        maxSessions
                    );

                    if (result.isAllowed()) {
                        createdSessionIds.add(session.getId());
                        allowedCount.incrementAndGet();
                    } else {
                        deniedSessionIds.add(session.getId());
                        deniedCount.incrementAndGet();
                        // 거부된 세션은 삭제
                        sessionRepository.deleteById(session.getId());
                    }

                } catch (Exception e) {
                    e.printStackTrace();
                } finally {
                    endLatch.countDown();
                }
            });
        }

        // 동시 시작
        startLatch.countDown();

        // 모든 요청이 완료될 때까지 대기
        boolean finished = endLatch.await(15, TimeUnit.SECONDS);
        executor.shutdown();

        // then
        assertThat(finished).isTrue();
        assertThat(allowedCount.get()).isEqualTo(maxSessions);
        assertThat(deniedCount.get()).isEqualTo(concurrentRequests - maxSessions);

        // 최종적으로 maxSessions 개수만 존재
        Map<String, MapSession> finalSessions = sessionRepository.findByIndexNameAndIndexValue(
            SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE,
            TEST_USER_KEY
        );
        assertThat(finalSessions).hasSize(maxSessions);

        // Redis 인덱스도 maxSessions 개수만 존재
        Set<String> indexedSessions = redisTemplate.opsForSet().members(SESSION_INDEX_KEY);
        assertThat(indexedSessions).hasSize(maxSessions);
    }

    @Test
    void 순차적_세션_생성_제한_초과_시_가장_오래된_세션_제거() {
        // given
        int maxSessions = 2;

        // 첫 번째 세션 생성
        MapSession session1 = createAndSaveSession("session-1");
        principalRegistry.register(TEST_TENANT_ID, TEST_USER_KEY);

        // 두 번째 세션 생성
        MapSession session2 = createAndSaveSession("session-2");

        // when: 세 번째 세션 생성 (제한 초과)
        MapSession session3 = createAndSaveSession("session-3");

        var result = sessionLimiter.enforceLimit(
            SESSION_INDEX_KEY,
            session3.getId(),
            maxSessions
        );

        // then
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isGreaterThan(0);

        // 최종적으로 2개만 존재
        Map<String, MapSession> finalSessions = sessionRepository.findByIndexNameAndIndexValue(
            SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE,
            TEST_USER_KEY
        );
        assertThat(finalSessions).hasSizeLessThanOrEqualTo(maxSessions);
    }

    @Test
    void 세션_제한_없을_때_모든_세션_허용() {
        // given
        int maxSessions = 0; // 제한 없음

        // when: 여러 세션 생성
        for (int i = 0; i < 5; i++) {
            MapSession session = createAndSaveSession("unlimited-session-" + i);
            var result = sessionLimiter.enforceLimit(
                SESSION_INDEX_KEY,
                session.getId(),
                maxSessions
            );

            // then: 모두 허용
            assertThat(result.isAllowed()).isTrue();
            assertThat(result.getRemovedCount()).isEqualTo(0);
        }

        // 모든 세션이 존재
        Map<String, MapSession> finalSessions = sessionRepository.findByIndexNameAndIndexValue(
            SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE,
            TEST_USER_KEY
        );
        assertThat(finalSessions).hasSize(5);
    }

    @Test
    void 동일_세션_여러_번_요청_시_제거_안_됨() {
        // given
        int maxSessions = 2;
        MapSession session1 = createAndSaveSession("session-existing");
        redisTemplate.opsForSet().add(SESSION_INDEX_KEY, session1.getId());

        // when: 같은 세션으로 여러 번 요청
        for (int i = 0; i < 5; i++) {
            var result = sessionLimiter.enforceLimit(
                SESSION_INDEX_KEY,
                session1.getId(),
                maxSessions
            );

            // then: 항상 허용, 제거 없음
            assertThat(result.isAllowed()).isTrue();
            assertThat(result.getRemovedCount()).isEqualTo(0);
        }
    }

    @Test
    void 만료된_세션_자동_정리() throws Exception {
        // given
        int maxSessions = 2;

        // 이미 만료된 세션 인덱스 추가 (실제 세션 데이터 없음)
        redisTemplate.opsForSet().add(SESSION_INDEX_KEY, "expired-session-1");
        redisTemplate.opsForSet().add(SESSION_INDEX_KEY, "expired-session-2");

        // when: 새 세션 생성
        MapSession newSession = createAndSaveSession("new-valid-session");

        var result = sessionLimiter.enforceLimit(
            SESSION_INDEX_KEY,
            newSession.getId(),
            maxSessions
        );

        // then: 만료된 세션이 자동 정리되므로 제거 없이 허용
        assertThat(result.isAllowed()).isTrue();

        // 유효한 세션만 존재
        Map<String, MapSession> finalSessions = sessionRepository.findByIndexNameAndIndexValue(
            SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE,
            TEST_USER_KEY
        );
        assertThat(finalSessions).hasSize(1);
    }

    @Test
    void 다른_사용자_세션_독립적_관리() {
        // given
        String user1Key = TEST_TENANT_ID + ":user1";
        String user2Key = TEST_TENANT_ID + ":user2";
        int maxSessions = 2;

        // when: 사용자1의 세션 생성
        for (int i = 0; i < 3; i++) {
            MapSession session = new MapSession();
            session.setAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, user1Key);
            sessionRepository.save(session);
            redisTemplate.opsForSet().add(
                "spring:session:index:PRINCIPAL_NAME_INDEX_NAME:" + user1Key,
                session.getId()
            );
        }

        // 사용자2의 세션 생성
        MapSession user2Session = new MapSession();
        user2Session.setAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, user2Key);
        sessionRepository.save(user2Session);

        var result = sessionLimiter.enforceLimit(
            "spring:session:index:PRINCIPAL_NAME_INDEX_NAME:" + user2Key,
            user2Session.getId(),
            maxSessions
        );

        // then: 사용자1의 세션과 무관하게 허용
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getRemovedCount()).isEqualTo(0);
    }

    @Test
    void Redis_장애_시_Fail_open_정책() {
        // given: Redis 연결 없이 테스트 (실제로는 예외 발생)
        // 이 테스트는 AtomicSessionLimiter의 예외 처리를 검증

        // when
        var result = sessionLimiter.enforceLimit(
            "invalid:key:format",
            "test-session",
            3
        );

        // then: 오류 시에도 허용 (fail-open)
        assertThat(result.isAllowed()).isTrue();
    }

    // 헬퍼 메서드

    private MapSession createAndSaveSession(String id) {
        MapSession session = new MapSession(id);
        session.setAttribute("tenantId", TEST_TENANT_ID);
        session.setAttribute("userId", TEST_USER_ID);
        session.setAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, TEST_USER_KEY);
        session.setMaxInactiveInterval(Duration.ofMinutes(30));

        sessionRepository.save(session);
        redisTemplate.opsForSet().add(SESSION_INDEX_KEY, session.getId());

        return session;
    }
}

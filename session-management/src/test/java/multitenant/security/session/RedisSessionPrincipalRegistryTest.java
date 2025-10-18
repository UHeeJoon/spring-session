package multitenant.security.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.Set;
import multitenant.security.testconfig.AbstractIntegrationTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.annotation.DirtiesContext;

/**
 * RedisSessionPrincipalRegistry 통합 테스트.
 *
 * <p>Testcontainers Redis를 사용한 분산 환경에서의 프린시펄 레지스트리 동작을 검증합니다.</p>
 *
 * @since Phase 2
 */
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class RedisSessionPrincipalRegistryTest extends AbstractIntegrationTest {

    @Autowired
    private PrincipalRegistry principalRegistry;

    @Autowired
    private StringRedisTemplate redisTemplate;

    private static final String TEST_TENANT_ID = "tenant-test";
    private static final String TEST_PRINCIPAL_1 = "tenant-test:user1";
    private static final String TEST_PRINCIPAL_2 = "tenant-test:user2";

    @BeforeEach
    void setUp() {
        // Redis 테스트 데이터 정리
        Set<String> keys = redisTemplate.keys("session:principals:*");
        if (keys != null && !keys.isEmpty()) {
            redisTemplate.delete(keys);
        }
    }

    @AfterEach
    void tearDown() {
        // 테스트 후 정리
        Set<String> keys = redisTemplate.keys("session:principals:*");
        if (keys != null && !keys.isEmpty()) {
            redisTemplate.delete(keys);
        }
    }

    @Test
    void 프린시펄_등록_성공() {
        // when
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);

        // then
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).contains(TEST_PRINCIPAL_1);
    }

    @Test
    void 여러_프린시펄_등록() {
        // when
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_2);

        // then
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).containsExactlyInAnyOrder(TEST_PRINCIPAL_1, TEST_PRINCIPAL_2);
    }

    @Test
    void 중복_등록_시_하나만_저장() {
        // when
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);

        // then
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).hasSize(1).contains(TEST_PRINCIPAL_1);
    }

    @Test
    void 등록_해제_성공() {
        // given
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_2);

        // when
        principalRegistry.unregisterIfEmpty(TEST_TENANT_ID, TEST_PRINCIPAL_1, false);

        // then
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).containsExactly(TEST_PRINCIPAL_2);
    }

    @Test
    void 마지막_프린시펄_제거_시_키_삭제() {
        // given
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);

        // when
        principalRegistry.unregisterIfEmpty(TEST_TENANT_ID, TEST_PRINCIPAL_1, false);

        // then
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).isEmpty();

        // Redis 키도 삭제되었는지 확인
        String key = "session:principals:" + TEST_TENANT_ID.toLowerCase();
        Boolean exists = redisTemplate.hasKey(key);
        assertThat(exists).isFalse();
    }

    @Test
    void 세션_남아있으면_등록_해제_안_됨() {
        // given
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);

        // when
        principalRegistry.unregisterIfEmpty(TEST_TENANT_ID, TEST_PRINCIPAL_1, true);

        // then: 여전히 존재해야 함
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).contains(TEST_PRINCIPAL_1);
    }

    @Test
    void 존재하지_않는_테넌트_조회_시_빈_Set_반환() {
        // when
        Set<String> principals = principalRegistry.principalsForTenant("non-existent-tenant");

        // then
        assertThat(principals).isEmpty();
    }

    @Test
    void TTL_설정_확인() {
        // when
        principalRegistry.register(TEST_TENANT_ID, TEST_PRINCIPAL_1);

        // then
        String key = "session:principals:" + TEST_TENANT_ID.toLowerCase();
        Long ttl = redisTemplate.getExpire(key, java.util.concurrent.TimeUnit.SECONDS);

        assertThat(ttl).isNotNull();
        assertThat(ttl).isGreaterThan(0);
        assertThat(ttl).isLessThanOrEqualTo(Duration.ofHours(24).getSeconds());
    }

    @Test
    void 빈_테넌트ID_처리() {
        // when
        principalRegistry.register("", TEST_PRINCIPAL_1);
        principalRegistry.register(null, TEST_PRINCIPAL_1);

        // then: 등록되지 않아야 함
        Set<String> principals1 = principalRegistry.principalsForTenant("");
        Set<String> principals2 = principalRegistry.principalsForTenant(null);

        assertThat(principals1).isEmpty();
        assertThat(principals2).isEmpty();
    }

    @Test
    void 빈_프린시펄_키_처리() {
        // when
        principalRegistry.register(TEST_TENANT_ID, "");
        principalRegistry.register(TEST_TENANT_ID, null);

        // then: 등록되지 않아야 함
        Set<String> principals = principalRegistry.principalsForTenant(TEST_TENANT_ID);
        assertThat(principals).isEmpty();
    }

    @Test
    void 대소문자_무시_정규화() {
        // given
        String upperTenantId = "TENANT-TEST";
        String lowerTenantId = "tenant-test";

        // when
        principalRegistry.register(upperTenantId, TEST_PRINCIPAL_1);

        // then: 대소문자 관계없이 조회 가능
        Set<String> principals1 = principalRegistry.principalsForTenant(upperTenantId);
        Set<String> principals2 = principalRegistry.principalsForTenant(lowerTenantId);

        assertThat(principals1).containsExactly(TEST_PRINCIPAL_1);
        assertThat(principals2).containsExactly(TEST_PRINCIPAL_1);
    }

    @Test
    void 여러_테넌트_독립적_관리() {
        // given
        String tenant1 = "tenant1";
        String tenant2 = "tenant2";
        String principal1 = "tenant1:user1";
        String principal2 = "tenant2:user2";

        // when
        principalRegistry.register(tenant1, principal1);
        principalRegistry.register(tenant2, principal2);

        // then
        Set<String> principals1 = principalRegistry.principalsForTenant(tenant1);
        Set<String> principals2 = principalRegistry.principalsForTenant(tenant2);

        assertThat(principals1).containsExactly(principal1);
        assertThat(principals2).containsExactly(principal2);
    }

    @Test
    void RedisSessionPrincipalRegistry_인스턴스_확인() {
        // RedisSessionPrincipalRegistry가 실제로 사용되고 있는지 확인
        assertThat(principalRegistry).isInstanceOf(RedisSessionPrincipalRegistry.class);
    }
}

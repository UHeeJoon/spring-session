package multitenant.security.testconfig;

import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.MySQLContainer;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/**
 * Testcontainers 기반 통합 테스트 추상 클래스.
 *
 * <p>MySQL 8.0과 Redis 7를 자동으로 시작하고 Spring 프로퍼티를 주입합니다.</p>
 *
 * <h3>사용법</h3>
 * <pre>{@code
 * class MyIntegrationTest extends AbstractIntegrationTest {
 *     @Test
 *     void testSomething() {
 *         // MySQL과 Redis가 자동으로 준비됨
 *     }
 * }
 * }</pre>
 *
 * <h3>특징</h3>
 * <ul>
 *   <li>테스트 클래스 당 한 번만 컨테이너 시작 (성능 최적화)</li>
 *   <li>테스트 간 데이터 격리 (@DirtiesContext 사용 권장)</li>
 *   <li>자동 포트 할당 (충돌 방지)</li>
 * </ul>
 *
 * @since Phase 2.5
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("integration-test")
@Testcontainers
public abstract class AbstractIntegrationTest {

    /**
     * MySQL 8.0 컨테이너.
     *
     * <p>모든 테스트 클래스가 공유하는 싱글톤 컨테이너입니다.</p>
     */
    @Container
    protected static final MySQLContainer<?> MYSQL_CONTAINER = new MySQLContainer<>(
        DockerImageName.parse("mysql:8.0.35")
    )
        .withDatabaseName("session_test")
        .withUsername("test")
        .withPassword("test")
        .withReuse(true);  // 테스트 실행 간 재사용

    /**
     * Redis 7 컨테이너.
     *
     * <p>세션 저장소 및 Lua 스크립트 테스트용입니다.</p>
     */
    @Container
    protected static final GenericContainer<?> REDIS_CONTAINER = new GenericContainer<>(
        DockerImageName.parse("redis:7-alpine")
    )
        .withExposedPorts(6379)
        .withReuse(true);  // 테스트 실행 간 재사용

    /**
     * 동적 프로퍼티 등록.
     *
     * <p>Testcontainers가 할당한 포트를 Spring에 주입합니다.</p>
     */
    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        // MySQL 설정
        registry.add("spring.datasource.url", MYSQL_CONTAINER::getJdbcUrl);
        registry.add("spring.datasource.username", MYSQL_CONTAINER::getUsername);
        registry.add("spring.datasource.password", MYSQL_CONTAINER::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "com.mysql.cj.jdbc.Driver");

        // Redis 설정
        registry.add("spring.data.redis.host", REDIS_CONTAINER::getHost);
        registry.add("spring.data.redis.port", () -> REDIS_CONTAINER.getMappedPort(6379));

        // Flyway 설정
        registry.add("spring.flyway.enabled", () -> "true");
        registry.add("spring.flyway.locations", () -> "classpath:db/migration");

        // JPA 설정
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "validate");
        registry.add("spring.jpa.show-sql", () -> "false");
    }

    /**
     * 테스트 헬퍼: MySQL 컨테이너 연결 상태 확인.
     */
    protected boolean isMySQLRunning() {
        return MYSQL_CONTAINER.isRunning();
    }

    /**
     * 테스트 헬퍼: Redis 컨테이너 연결 상태 확인.
     */
    protected boolean isRedisRunning() {
        return REDIS_CONTAINER.isRunning();
    }
}

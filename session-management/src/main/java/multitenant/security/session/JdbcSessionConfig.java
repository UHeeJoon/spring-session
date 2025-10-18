package multitenant.security.session;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.ConversionService;
import org.springframework.core.serializer.support.DeserializingConverter;
import org.springframework.core.serializer.support.SerializingConverter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.session.config.SessionRepositoryCustomizer;
import org.springframework.session.jdbc.JdbcIndexedSessionRepository;
import org.springframework.transaction.support.TransactionOperations;

import javax.sql.DataSource;
import java.util.UUID;

/**
 * JDBC 기반 Session Repository 설정 (Fallback용)
 *
 * <p>Redis가 다운되었을 때 사용할 MySQL 기반의 Session 저장소를 설정합니다.
 */
@Configuration
public class JdbcSessionConfig {

    /**
     * JDBC Session Repository Bean 생성
     *
     * @param jdbcTemplate JdbcTemplate for database operations
     * @param transactionOperations Transaction management
     * @param conversionService Type conversion service
     * @return JdbcIndexedSessionRepository configured for fallback
     */
    @Bean(name = "jdbcSessionRepository")
    public FindByIndexNameSessionRepository<Session> jdbcSessionRepository(
            JdbcTemplate jdbcTemplate,
            TransactionOperations transactionOperations,
            @Qualifier("springSessionConversionService") ConversionService conversionService) {

        JdbcIndexedSessionRepository repository = new JdbcIndexedSessionRepository(
            jdbcTemplate,
            transactionOperations
        );

        // Conversion service 설정 (세션 속성 직렬화/역직렬화)
        repository.setConversionService(conversionService);

        // Default table name은 SPRING_SESSION (V8 migration에서 생성한 테이블)
        repository.setTableName("SPRING_SESSION");

        // UUID 기반 세션 ID 생성 (Redis와 동일한 방식)
        repository.setSessionIdGenerator(() -> UUID.randomUUID().toString());

        // 기본 세션 타임아웃 (30분)
        repository.setDefaultMaxInactiveInterval(1800);

        // JdbcIndexedSessionRepository는 FindByIndexNameSessionRepository를 구현함
        return (FindByIndexNameSessionRepository<Session>) (FindByIndexNameSessionRepository<?>) repository;
    }

    /**
     * JDBC Template 생성 (이미 DataSource가 있으므로 추가 설정 불필요)
     */
    @Bean
    public JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }

    /**
     * Spring Session Conversion Service
     * 세션 속성을 byte[]로 직렬화/역직렬화하기 위한 설정
     */
    @Bean(name = "springSessionConversionService")
    public ConversionService springSessionConversionService() {
        org.springframework.core.convert.support.GenericConversionService conversionService =
            new org.springframework.core.convert.support.GenericConversionService();

        // Object -> byte[] (직렬화)
        conversionService.addConverter(Object.class, byte[].class,
            new SerializingConverter());

        // byte[] -> Object (역직렬화)
        conversionService.addConverter(byte[].class, Object.class,
            new DeserializingConverter());

        return conversionService;
    }
}

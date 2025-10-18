package multitenant.security.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import java.time.Duration;
import java.util.UUID;
import multitenant.security.session.ResilientSessionRepository;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.FlushMode;
import org.springframework.session.Session;
import org.springframework.session.data.redis.RedisIndexedSessionRepository;

@Configuration
public class MultiTenantSessionConfig {

  @Bean
  @ConditionalOnMissingBean(LettuceConnectionFactory.class)
  public LettuceConnectionFactory lettuceConnectionFactory() {
    return new LettuceConnectionFactory();
  }

  @Bean
  @ConditionalOnMissingBean(ObjectMapper.class)
  public ObjectMapper objectMapper(Jackson2ObjectMapperBuilder builder) {
    return builder
        .modules(new JavaTimeModule())
        .build();
  }

  @Bean
  @ConditionalOnMissingBean(name = "springSessionDefaultRedisSerializer")
  public RedisSerializer<Object> springSessionDefaultRedisSerializer(ObjectMapper objectMapper) {
    return RedisSerializer.java();
  }

  @Bean
  @ConditionalOnMissingBean(name = "sessionRedisOperations")
  public RedisOperations<String, Object> sessionRedisOperations(
      LettuceConnectionFactory lettuceConnectionFactory,
      RedisSerializer<Object> springSessionDefaultRedisSerializer) {

    RedisTemplate<String, Object> redisTemplate = new RedisTemplate<>();

    redisTemplate.setConnectionFactory(lettuceConnectionFactory);
    redisTemplate.setDefaultSerializer(springSessionDefaultRedisSerializer);
    redisTemplate.setKeySerializer(RedisSerializer.string());
    redisTemplate.setHashKeySerializer(RedisSerializer.string());

    return redisTemplate;
  }

  @Bean(name = "redisSessionRepository")
  @ConditionalOnMissingBean(name = "redisSessionRepository")
  public RedisIndexedSessionRepository redisSessionRepository(
      RedisOperations<String, Object> sessionRedisOperations) {
    RedisIndexedSessionRepository repository =
        new RedisIndexedSessionRepository(sessionRedisOperations);

    // Redis namespace 설정 (tenant isolation)
    repository.setRedisKeyNamespace("octatco:sso");

    repository.setFlushMode(FlushMode.IMMEDIATE);
    // 기본 세션 timeout 은 짧게 유지하고
    repository.setDefaultMaxInactiveInterval(Duration.ofSeconds(1800));

    // UUID 기반으로 세션 키 생성
    repository.setSessionIdGenerator(() -> UUID.randomUUID().toString());
    return repository;
  }

  /**
   * CircuitBreaker를 사용하여 Redis와 JDBC 간 Fallback을 제공하는 Session Repository
   * Redis가 다운되면 자동으로 JDBC로 전환됩니다.
   */
  @Bean
  @Primary
  @ConditionalOnMissingBean(ResilientSessionRepository.class)
  public FindByIndexNameSessionRepository<Session> sessionRepository(
      @Qualifier("redisSessionRepository") RedisIndexedSessionRepository redisRepository,
      @Qualifier("jdbcSessionRepository") FindByIndexNameSessionRepository<Session> jdbcRepository,
      CircuitBreakerRegistry circuitBreakerRegistry) {
    // RedisIndexedSessionRepository는 FindByIndexNameSessionRepository를 구현
    @SuppressWarnings("unchecked")
    FindByIndexNameSessionRepository<Session> redisRepo =
        (FindByIndexNameSessionRepository<Session>) (FindByIndexNameSessionRepository<?>) redisRepository;
    return new ResilientSessionRepository(redisRepo, jdbcRepository, circuitBreakerRegistry);
  }

}

package multitenant.security.config;

import com.github.benmanes.caffeine.cache.Caffeine;
import java.time.Duration;
import java.util.Arrays;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.cache.caffeine.CaffeineCache;
import org.springframework.cache.support.SimpleCacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

/**
 * 캐시 설정.
 *
 * <h3>캐시 전략</h3>
 * <ul>
 *   <li>session-policies: 세션 정책 목록 (TTL 5분, 최대 1000개)</li>
 *   <li>security-levels: 사용자 보안 레벨 (TTL 30초, 최대 10000개)</li>
 * </ul>
 */
@Configuration
@EnableCaching
public class CacheConfig {

    @Bean
    @ConditionalOnMissingBean(CacheManager.class)
    public CacheManager cacheManager() {
        SimpleCacheManager cacheManager = new SimpleCacheManager();

        // 세션 정책 캐시: 5분 TTL (정책은 거의 변하지 않음)
        Cache policiesCache = new CaffeineCache("session-policies",
                Caffeine.newBuilder()
                        .maximumSize(1000)
                        .expireAfterWrite(Duration.ofMinutes(5))
                        .recordStats()
                        .build());

        // 보안 레벨 캐시: 10초 TTL (빠른 보안 대응을 위해 단축)
        // Phase 3 개선: 30초 → 10초로 단축하여 보안 이벤트 발생 시 빠른 반영
        Cache securityLevelsCache = new CaffeineCache("security-levels",
                Caffeine.newBuilder()
                        .maximumSize(10000)
                        .expireAfterWrite(Duration.ofSeconds(10))
                        .recordStats()
                        .build());

        cacheManager.setCaches(Arrays.asList(policiesCache, securityLevelsCache));
        return cacheManager;
    }

    @Bean
    @ConditionalOnMissingBean(StringRedisTemplate.class)
    public StringRedisTemplate stringRedisTemplate(RedisConnectionFactory factory) {
        return new StringRedisTemplate(factory);
    }
}

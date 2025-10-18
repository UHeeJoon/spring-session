package multitenant.security.ratelimit;

import io.github.bucket4j.distributed.proxy.ProxyManager;
import io.github.bucket4j.redis.lettuce.cas.LettuceBasedProxyManager;
import io.lettuce.core.RedisClient;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.codec.RedisCodec;
import io.lettuce.core.codec.StringCodec;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;

/**
 * Rate Limiting 설정.
 *
 * <p>Bucket4j와 Redis를 연동하여 분산 환경에서 Rate Limiting을 구현합니다.</p>
 *
 * <h3>분산 환경 Rate Limiting</h3>
 * <pre>
 * [서버 A] 요청 1 → Redis에서 토큰 소비
 * [서버 B] 요청 2 → 같은 Redis 버킷에서 토큰 소비
 * [서버 C] 요청 3 → 동일한 Rate Limit 적용
 * </pre>
 *
 * @since Phase 3
 */
@Configuration
@RequiredArgsConstructor
public class RateLimitConfig {

    private final RedisConnectionFactory redisConnectionFactory;

    /**
     * Bucket4j ProxyManager를 생성합니다.
     *
     * <p>Redis를 백엔드로 사용하여 분산 환경에서 Rate Limiting 상태를 공유합니다.</p>
     *
     * @return Bucket4j ProxyManager
     */
    @Bean
    public ProxyManager<String> proxyManager() {
        // Lettuce 기반 Redis 클라이언트 생성
        LettuceConnectionFactory lettuceFactory = (LettuceConnectionFactory) redisConnectionFactory;
        RedisClient redisClient = RedisClient.create(
                String.format("redis://%s:%d",
                        lettuceFactory.getHostName(),
                        lettuceFactory.getPort())
        );

        StatefulRedisConnection<String, byte[]> connection = redisClient.connect(
                RedisCodec.of(StringCodec.UTF8, ByteArrayCodec.INSTANCE)
        );

        // Bucket4j Redis 프록시 매니저 생성
        return LettuceBasedProxyManager.builderFor(connection).build();
    }
}

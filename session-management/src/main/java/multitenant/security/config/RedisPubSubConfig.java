package multitenant.security.config;

import multitenant.security.policy.infrastructure.cache.PolicyCacheEvictionListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.listener.ChannelTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.data.redis.listener.adapter.MessageListenerAdapter;

/**
 * Redis Pub/Sub 설정.
 *
 * <p>정책 캐시 무효화 이벤트를 분산 환경의 모든 서버에 전파합니다.</p>
 *
 * @since Phase 3
 */
@Configuration
public class RedisPubSubConfig {

    private static final String POLICY_CACHE_EVICT_CHANNEL = "policy-cache-evict";

    /**
     * Redis 메시지 리스너 컨테이너를 생성합니다.
     *
     * @param connectionFactory Redis 연결 팩토리
     * @param listenerAdapter 메시지 리스너 어댑터
     * @return Redis 메시지 리스너 컨테이너
     */
    @Bean
    public RedisMessageListenerContainer redisMessageListenerContainer(
            RedisConnectionFactory connectionFactory,
            MessageListenerAdapter policyEvictionListenerAdapter) {

        RedisMessageListenerContainer container = new RedisMessageListenerContainer();
        container.setConnectionFactory(connectionFactory);
        container.addMessageListener(
            policyEvictionListenerAdapter,
            new ChannelTopic(POLICY_CACHE_EVICT_CHANNEL)
        );
        return container;
    }

    /**
     * 정책 캐시 무효화 리스너 어댑터를 생성합니다.
     *
     * @param listener 정책 캐시 무효화 리스너
     * @return 메시지 리스너 어댑터
     */
    @Bean
    public MessageListenerAdapter policyEvictionListenerAdapter(
            PolicyCacheEvictionListener listener) {
        return new MessageListenerAdapter(listener, "onMessage");
    }
}

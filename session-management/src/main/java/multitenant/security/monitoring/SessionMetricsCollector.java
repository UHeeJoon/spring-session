package multitenant.security.monitoring;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;

/**
 * 세션 메트릭 수집기.
 *
 * <p>Micrometer를 사용하여 세션 관련 메트릭을 Prometheus에 노출합니다.</p>
 *
 * <h3>수집 메트릭</h3>
 * <ul>
 *   <li>session.created - 세션 생성 수</li>
 *   <li>session.destroyed - 세션 종료 수</li>
 *   <li>session.limit.enforced - 세션 제한 적용 수</li>
 *   <li>session.limit.exceeded - 세션 제한 초과 수</li>
 *   <li>session.reauth.required - 재인증 요구 수</li>
 *   <li>session.reauth.completed - 재인증 완료 수</li>
 * </ul>
 *
 * <h3>특징</h3>
 * <ul>
 *   <li>비동기 이벤트 처리 (@Async)</li>
 *   <li>테넌트별 메트릭 태그</li>
 *   <li>실패 시 로깅 (메트릭 수집 실패가 서비스에 영향 없음)</li>
 * </ul>
 *
 * @since Phase 2.5
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SessionMetricsCollector {

    private final MeterRegistry meterRegistry;
    private final ConcurrentMap<String, Counter> counterCache = new ConcurrentHashMap<>();

    /**
     * 세션 생성 이벤트 처리.
     */
    @Async
    @EventListener
    public void onSessionCreated(SessionEvent.SessionCreated event) {
        try {
            getOrCreateCounter("session.created", event.tenantId()).increment();
            log.debug("세션 생성 메트릭 수집: tenant={}, user={}, sessionId={}",
                event.tenantId(), event.userId(), event.sessionId());
        } catch (Exception e) {
            log.error("세션 생성 메트릭 수집 실패: {}", event, e);
        }
    }

    /**
     * 세션 종료 이벤트 처리.
     */
    @Async
    @EventListener
    public void onSessionDestroyed(SessionEvent.SessionDestroyed event) {
        try {
            Counter counter = getOrCreateCounter(
                "session.destroyed",
                event.tenantId(),
                "reason", event.reason().name()
            );
            counter.increment();

            log.debug("세션 종료 메트릭 수집: tenant={}, user={}, reason={}",
                event.tenantId(), event.userId(), event.reason());
        } catch (Exception e) {
            log.error("세션 종료 메트릭 수집 실패: {}", event, e);
        }
    }

    /**
     * 세션 제한 적용 이벤트 처리.
     */
    @Async
    @EventListener
    public void onSessionLimitEnforced(SessionEvent.SessionLimitEnforced event) {
        try {
            if (event.currentSessionDenied()) {
                getOrCreateCounter("session.limit.exceeded", event.tenantId()).increment();
                log.warn("세션 제한 초과: tenant={}, user={}, maxSessions={}",
                    event.tenantId(), event.userId(), event.maxSessions());
            } else {
                getOrCreateCounter("session.limit.enforced", event.tenantId()).increment();
                if (event.removedCount() > 0) {
                    log.info("세션 제한 적용: tenant={}, user={}, removed={}",
                        event.tenantId(), event.userId(), event.removedCount());
                }
            }
        } catch (Exception e) {
            log.error("세션 제한 메트릭 수집 실패: {}", event, e);
        }
    }

    /**
     * 재인증 필요 이벤트 처리.
     */
    @Async
    @EventListener
    public void onReauthRequired(SessionEvent.ReauthRequired event) {
        try {
            Counter counter = getOrCreateCounter(
                "session.reauth.required",
                event.tenantId(),
                "level", event.securityLevel()
            );
            counter.increment();

            log.info("재인증 요구: tenant={}, user={}, level={}, reason={}",
                event.tenantId(), event.userId(), event.securityLevel(), event.reason());
        } catch (Exception e) {
            log.error("재인증 요구 메트릭 수집 실패: {}", event, e);
        }
    }

    /**
     * 재인증 완료 이벤트 처리.
     */
    @Async
    @EventListener
    public void onReauthCompleted(SessionEvent.ReauthCompleted event) {
        try {
            Counter counter = getOrCreateCounter(
                "session.reauth.completed",
                event.tenantId(),
                "method", event.method(),
                "success", String.valueOf(event.success())
            );
            counter.increment();

            log.info("재인증 완료: tenant={}, user={}, method={}, success={}",
                event.tenantId(), event.userId(), event.method(), event.success());
        } catch (Exception e) {
            log.error("재인증 완료 메트릭 수집 실패: {}", event, e);
        }
    }

    /**
     * Counter 캐시 조회 또는 생성.
     *
     * <p>동일한 메트릭에 대해 매번 생성하지 않고 캐시에서 재사용합니다.</p>
     */
    private Counter getOrCreateCounter(String name, String tenantId, String... additionalTags) {
        String cacheKey = buildCacheKey(name, tenantId, additionalTags);

        return counterCache.computeIfAbsent(cacheKey, key ->
            Counter.builder(name)
                .tag("tenant", tenantId)
                .tags(additionalTags)
                .description(getDescription(name))
                .register(meterRegistry)
        );
    }

    private String buildCacheKey(String name, String tenantId, String... additionalTags) {
        StringBuilder sb = new StringBuilder(name).append(":").append(tenantId);
        for (int i = 0; i < additionalTags.length; i += 2) {
            sb.append(":").append(additionalTags[i]).append("=").append(additionalTags[i + 1]);
        }
        return sb.toString();
    }

    private String getDescription(String name) {
        return switch (name) {
            case "session.created" -> "세션 생성 수";
            case "session.destroyed" -> "세션 종료 수";
            case "session.limit.enforced" -> "세션 제한 적용 수";
            case "session.limit.exceeded" -> "세션 제한 초과 수";
            case "session.reauth.required" -> "재인증 요구 수";
            case "session.reauth.completed" -> "재인증 완료 수";
            default -> "알 수 없는 메트릭";
        };
    }
}

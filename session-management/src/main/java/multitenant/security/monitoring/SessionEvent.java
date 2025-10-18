package multitenant.security.monitoring;

import java.time.Instant;
import lombok.NonNull;

/**
 * 세션 관련 이벤트.
 *
 * <p>Record를 사용하여 불변 이벤트 객체를 정의합니다.
 * 모니터링 및 감사 로깅에 사용됩니다.</p>
 *
 * @since Phase 2.5
 */
public sealed interface SessionEvent {

    @NonNull String tenantId();
    @NonNull String userId();
    @NonNull Instant occurredAt();
    @NonNull EventType type();

    enum EventType {
        SESSION_CREATED,
        SESSION_DESTROYED,
        SESSION_LIMIT_ENFORCED,
        SESSION_LIMIT_EXCEEDED,
        REAUTH_REQUIRED,
        REAUTH_COMPLETED
    }

    /**
     * 세션 생성 이벤트.
     */
    record SessionCreated(
        @NonNull String tenantId,
        @NonNull String userId,
        @NonNull String sessionId,
        @NonNull Instant occurredAt,
        String clientIp,
        String userAgent
    ) implements SessionEvent {
        @Override
        public EventType type() {
            return EventType.SESSION_CREATED;
        }
    }

    /**
     * 세션 종료 이벤트.
     */
    record SessionDestroyed(
        @NonNull String tenantId,
        @NonNull String userId,
        @NonNull String sessionId,
        @NonNull Instant occurredAt,
        DestructionReason reason
    ) implements SessionEvent {
        @Override
        public EventType type() {
            return EventType.SESSION_DESTROYED;
        }

        public enum DestructionReason {
            LOGOUT,
            TIMEOUT,
            LIMIT_EXCEEDED,
            MANUAL_INVALIDATION
        }
    }

    /**
     * 세션 제한 적용 이벤트.
     */
    record SessionLimitEnforced(
        @NonNull String tenantId,
        @NonNull String userId,
        @NonNull Instant occurredAt,
        int maxSessions,
        int removedCount,
        boolean currentSessionDenied
    ) implements SessionEvent {
        @Override
        public EventType type() {
            return currentSessionDenied ?
                EventType.SESSION_LIMIT_EXCEEDED :
                EventType.SESSION_LIMIT_ENFORCED;
        }
    }

    /**
     * 재인증 필요 이벤트.
     */
    record ReauthRequired(
        @NonNull String tenantId,
        @NonNull String userId,
        @NonNull String sessionId,
        @NonNull Instant occurredAt,
        String securityLevel,
        String reason
    ) implements SessionEvent {
        @Override
        public EventType type() {
            return EventType.REAUTH_REQUIRED;
        }
    }

    /**
     * 재인증 완료 이벤트.
     */
    record ReauthCompleted(
        @NonNull String tenantId,
        @NonNull String userId,
        @NonNull String sessionId,
        @NonNull Instant occurredAt,
        String method,
        boolean success
    ) implements SessionEvent {
        @Override
        public EventType type() {
            return EventType.REAUTH_COMPLETED;
        }
    }
}

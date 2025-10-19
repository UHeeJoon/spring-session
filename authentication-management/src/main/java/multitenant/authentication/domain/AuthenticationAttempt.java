package multitenant.authentication.domain;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * 인증 시도 이력 엔티티
 *
 * <p>모든 인증 시도를 기록하여 감사 추적 및 보안 분석에 활용합니다.</p>
 *
 * @since Phase 1
 */
@Entity
@Table(name = "authentication_attempts")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class AuthenticationAttempt {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId;

    @Column(name = "user_id", nullable = false, length = 64)
    private String userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AuthenticationMethod method;

    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false, length = 32)
    private AuthenticationTrigger triggerType;

    @Column(nullable = false)
    private Boolean success;

    @Column(name = "failure_reason", length = 100)
    private String failureReason;

    @Column(name = "ip_address", length = 45)
    private String ipAddress;

    @Column(name = "user_agent", length = 255)
    private String userAgent;

    @Column(name = "attempted_at", nullable = false)
    private Instant attemptedAt;

    /**
     * 성공한 인증 시도 기록
     */
    public static AuthenticationAttempt success(
            String tenantId,
            String userId,
            AuthenticationMethod method,
            AuthenticationTrigger triggerType,
            String ipAddress,
            String userAgent) {

        return new AuthenticationAttempt(
                null,
                tenantId,
                userId,
                method,
                triggerType,
                true,
                null,
                ipAddress,
                userAgent,
                Instant.now()
        );
    }

    /**
     * 실패한 인증 시도 기록
     */
    public static AuthenticationAttempt failure(
            String tenantId,
            String userId,
            AuthenticationMethod method,
            AuthenticationTrigger triggerType,
            String failureReason,
            String ipAddress,
            String userAgent) {

        return new AuthenticationAttempt(
                null,
                tenantId,
                userId,
                method,
                triggerType,
                false,
                failureReason,
                ipAddress,
                userAgent,
                Instant.now()
        );
    }

    /**
     * 성공 여부 확인
     */
    public boolean isSuccess() {
        return this.success != null && this.success;
    }
}

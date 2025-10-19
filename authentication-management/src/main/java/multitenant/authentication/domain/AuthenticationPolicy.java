package multitenant.authentication.domain;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import multitenant.security.securitylevel.SecurityLevel;

import java.time.Instant;

/**
 * 인증 정책 도메인 엔티티
 *
 * <p>어떤 조건에서 어떤 인증 방법을 요구할지 정의하는 정책입니다.</p>
 *
 * @since Phase 1
 */
@Entity
@Table(name = "authentication_policies")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class AuthenticationPolicy {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 200, unique = true)
    private String name;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "policy_order", nullable = false)
    private Integer policyOrder;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private PolicyStatus status;

    // 트리거 조건
    @Enumerated(EnumType.STRING)
    @Column(name = "trigger_type", nullable = false, length = 32)
    private AuthenticationTrigger triggerType;

    @Enumerated(EnumType.STRING)
    @Column(name = "required_security_level", length = 16)
    private SecurityLevel requiredSecurityLevel;

    // 요구 인증 방법 (JSON 형식)
    // 예: {"methods": ["TOTP", "PASSKEY"], "operator": "AND"}
    @Column(name = "authentication_requirements", columnDefinition = "TEXT", nullable = false)
    private String authenticationRequirements;

    // 감사 정보
    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "created_by", nullable = false)
    private Long createdBy;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @Column(name = "updated_by", nullable = false)
    private Long updatedBy;

    /**
     * 새로운 인증 정책 생성
     */
    public static AuthenticationPolicy create(
            String name,
            String description,
            Integer policyOrder,
            AuthenticationTrigger triggerType,
            SecurityLevel requiredSecurityLevel,
            String authenticationRequirements,
            Long actorId) {

        Instant now = Instant.now();
        return new AuthenticationPolicy(
                null,
                name,
                description,
                policyOrder,
                PolicyStatus.DRAFT,
                triggerType,
                requiredSecurityLevel,
                authenticationRequirements,
                now,
                actorId,
                now,
                actorId
        );
    }

    /**
     * 정책 활성화
     */
    public void activate() {
        this.status = PolicyStatus.ACTIVE;
        this.updatedAt = Instant.now();
    }

    /**
     * 정책 비활성화
     */
    public void deactivate() {
        this.status = PolicyStatus.INACTIVE;
        this.updatedAt = Instant.now();
    }

    /**
     * 정책 정보 업데이트
     */
    public void update(
            String name,
            String description,
            Integer policyOrder,
            AuthenticationTrigger triggerType,
            SecurityLevel requiredSecurityLevel,
            String authenticationRequirements,
            Long actorId) {

        this.name = name;
        this.description = description;
        this.policyOrder = policyOrder;
        this.triggerType = triggerType;
        this.requiredSecurityLevel = requiredSecurityLevel;
        this.authenticationRequirements = authenticationRequirements;
        this.updatedAt = Instant.now();
        this.updatedBy = actorId;
    }

    /**
     * 정책이 활성 상태인지 확인
     */
    public boolean isActive() {
        return this.status == PolicyStatus.ACTIVE;
    }
}

package multitenant.authentication.domain;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * 인증 정책 적용 대상 (Scope)
 *
 * <p>정책이 어떤 테넌트/그룹/사용자에게 적용되는지 정의합니다.</p>
 *
 * @since Phase 1
 */
@Entity
@Table(name = "authentication_policy_scopes")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class AuthenticationPolicyScope {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "policy_id", nullable = false)
    private Long policyId;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_type", nullable = false, length = 16)
    private PolicyScopeType scopeType;

    @Column(name = "scope_value", nullable = false, length = 128)
    private String scopeValue;

    @Enumerated(EnumType.STRING)
    @Column(name = "scope_role", nullable = false, length = 16)
    private ScopeRole scopeRole;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "created_by", nullable = false)
    private Long createdBy;

    /**
     * 새로운 스코프 생성
     */
    public static AuthenticationPolicyScope create(
            Long policyId,
            PolicyScopeType scopeType,
            String scopeValue,
            ScopeRole scopeRole,
            Long actorId) {

        return new AuthenticationPolicyScope(
                null,
                policyId,
                scopeType,
                scopeValue,
                scopeRole,
                Instant.now(),
                actorId
        );
    }

    /**
     * 스코프가 컨텍스트와 매칭되는지 확인
     */
    public boolean matches(PolicyScopeType type, String value) {
        if (this.scopeType != type) {
            return false;
        }

        // 대소문자 구분 없이 비교
        return this.scopeValue.equalsIgnoreCase(value);
    }

    /**
     * 포함 스코프인지 확인
     */
    public boolean isInclude() {
        return this.scopeRole == ScopeRole.INCLUDE;
    }

    /**
     * 제외 스코프인지 확인
     */
    public boolean isExclude() {
        return this.scopeRole == ScopeRole.EXCLUDE;
    }
}

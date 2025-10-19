package multitenant.authentication.domain;

/**
 * 정책 적용 대상 타입
 *
 * @since Phase 1
 */
public enum PolicyScopeType {
    /**
     * 테넌트 전체
     */
    TENANT,

    /**
     * 특정 그룹
     */
    GROUP,

    /**
     * 특정 사용자
     */
    USER,

    /**
     * 특정 역할 (Role)
     */
    ROLE
}

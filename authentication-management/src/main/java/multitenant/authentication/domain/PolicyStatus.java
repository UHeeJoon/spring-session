package multitenant.authentication.domain;

/**
 * 정책 상태 열거형
 *
 * @since Phase 1
 */
public enum PolicyStatus {
    /**
     * 활성 상태 - 정책이 적용됨
     */
    ACTIVE,

    /**
     * 비활성 상태 - 정책이 적용되지 않음
     */
    INACTIVE,

    /**
     * 초안 상태 - 작성 중이지만 아직 활성화되지 않음
     */
    DRAFT
}

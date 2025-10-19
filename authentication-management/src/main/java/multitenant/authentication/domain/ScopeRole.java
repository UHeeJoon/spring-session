package multitenant.authentication.domain;

/**
 * 스코프 역할
 *
 * <p>스코프가 포함(INCLUDE) 또는 제외(EXCLUDE)인지 정의합니다.</p>
 *
 * @since Phase 1
 */
public enum ScopeRole {
    /**
     * 포함 - 이 스코프에 해당하는 대상에 정책 적용
     */
    INCLUDE,

    /**
     * 제외 - 이 스코프에 해당하는 대상은 정책 적용 제외
     */
    EXCLUDE
}

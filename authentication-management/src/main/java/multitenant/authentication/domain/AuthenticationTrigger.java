package multitenant.authentication.domain;

/**
 * 인증 트리거 열거형
 *
 * <p>인증이 필요한 상황을 정의합니다.</p>
 *
 * @since Phase 1
 */
public enum AuthenticationTrigger {
    /**
     * 최초 로그인
     */
    LOGIN("로그인"),

    /**
     * 재인증 (Security Level 상승 등)
     */
    REAUTHENTICATION("재인증"),

    /**
     * Step-up 인증 (민감한 작업 수행 전)
     */
    STEP_UP("Step-up 인증"),

    /**
     * 세션 연장
     */
    SESSION_EXTENSION("세션 연장");

    private final String displayName;

    AuthenticationTrigger(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }
}

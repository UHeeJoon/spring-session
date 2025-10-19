package multitenant.authentication.domain;

/**
 * 인증 방법 열거형
 *
 * <p>시스템에서 지원하는 다양한 인증 방법을 정의합니다.</p>
 *
 * @since Phase 1
 */
public enum AuthenticationMethod {
    /**
     * 전통적인 패스워드 인증
     */
    PASSWORD("패스워드"),

    /**
     * TOTP (Time-based One-Time Password)
     * Google Authenticator 등의 OTP 앱 사용
     */
    TOTP("TOTP (OTP 앱)"),

    /**
     * WebAuthn Passkey (Platform Authenticator)
     * Touch ID, Face ID, Windows Hello 등
     */
    PASSKEY("Passkey (생체인증)"),

    /**
     * WebAuthn Security Key (Roaming Authenticator)
     * USB 보안 키 (YubiKey 등)
     */
    SECURITY_KEY("보안 키 (USB)"),

    /**
     * 이메일 매직 링크
     * 일회용 링크를 이메일로 전송
     */
    MAGIC_LINK("이메일 매직 링크"),

    /**
     * SMS OTP
     * 문자 메시지로 일회용 코드 전송
     */
    SMS_OTP("SMS OTP");

    private final String displayName;

    AuthenticationMethod(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    /**
     * 패스워드리스 인증 방법 여부 확인
     */
    public boolean isPasswordless() {
        return this != PASSWORD;
    }

    /**
     * 하드웨어 토큰 기반 인증 여부 확인
     */
    public boolean isHardwareToken() {
        return this == PASSKEY || this == SECURITY_KEY;
    }
}

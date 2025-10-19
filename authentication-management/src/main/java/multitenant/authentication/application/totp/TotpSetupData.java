package multitenant.authentication.application.totp;

import java.time.Instant;

/**
 * TOTP 설정 데이터
 *
 * @param secret TOTP 시크릿 키 (Base32 인코딩)
 * @param otpAuthUri OTP Auth URI (QR 코드 생성용)
 * @param createdAt 생성 시각
 * @param deeplinkToken 모바일 딥링크 토큰
 */
public record TotpSetupData(
        String secret,
        String otpAuthUri,
        Instant createdAt,
        String deeplinkToken
) {
    public TotpSetupData withDeeplinkToken(String newToken) {
        return new TotpSetupData(secret, otpAuthUri, createdAt, newToken);
    }
}

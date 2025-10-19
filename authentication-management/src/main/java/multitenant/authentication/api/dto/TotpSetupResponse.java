package multitenant.authentication.api.dto;

/**
 * TOTP 설정 응답
 */
public record TotpSetupResponse(
        String secret,
        String otpAuthUri,
        String qrCodeDataUri,
        String verificationCode,
        int codeDigits
) {
}

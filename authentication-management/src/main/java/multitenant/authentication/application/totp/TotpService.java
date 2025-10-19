package multitenant.authentication.application.totp;

import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorConfig;
import com.warrenstrange.googleauth.GoogleAuthenticatorKey;
import com.warrenstrange.googleauth.HmacHashFunction;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

/**
 * TOTP (Time-based One-Time Password) 인증 서비스
 *
 * <p>Google Authenticator 호환 TOTP 인증을 제공합니다.</p>
 *
 * @since Phase 2
 */
@Service
public class TotpService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int DEEPLINK_TOKEN_BYTES = 32; // 256-bit token

    private final GoogleAuthenticator googleAuthenticator;
    private final GoogleAuthenticatorConfig config;

    public TotpService() {
        this.config = new GoogleAuthenticatorConfig.GoogleAuthenticatorConfigBuilder()
                .setHmacHashFunction(HmacHashFunction.HmacSHA512)
                .setCodeDigits(8)
                .setWindowSize(1)
                .setTimeStepSizeInMillis(Duration.ofSeconds(30).toMillis())
                .build();
        this.googleAuthenticator = new GoogleAuthenticator(config);
    }

    /**
     * TOTP 인증 정보 생성
     *
     * @param accountName 계정 이름 (사용자 이름 또는 이메일)
     * @param issuer 발급자 (테넌트 이름 또는 애플리케이션 이름)
     * @return TOTP 설정 데이터
     */
    public TotpSetupData createCredentials(String accountName, String issuer) {
        GoogleAuthenticatorKey key = googleAuthenticator.createCredentials();
        String otpAuthUri = buildOtpAuthUri(accountName, issuer, key);
        String deeplinkToken = generateDeeplinkToken();
        return new TotpSetupData(key.getKey(), otpAuthUri, Instant.now(), deeplinkToken);
    }

    /**
     * 딥링크 토큰 갱신
     */
    public TotpSetupData refreshDeeplinkToken(TotpSetupData data) {
        return data.withDeeplinkToken(generateDeeplinkToken());
    }

    /**
     * OTP Auth URI 생성
     */
    private String buildOtpAuthUri(String accountName, String issuer, GoogleAuthenticatorKey key) {
        String label = urlEncode(issuer + ":" + accountName);
        String encodedIssuer = urlEncode(issuer);
        int digits = config.getCodeDigits();
        int periodSeconds = (int) (config.getTimeStepSizeInMillis() / 1000L);
        return "otpauth://totp/" + label
                + "?secret=" + key.getKey()
                + "&issuer=" + encodedIssuer
                + "&digits=" + digits
                + "&period=" + periodSeconds
                + "&algorithm=SHA512";
    }

    /**
     * URL 인코딩
     */
    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /**
     * 딥링크 토큰 생성
     */
    private String generateDeeplinkToken() {
        byte[] bytes = new byte[DEEPLINK_TOKEN_BYTES];
        SECURE_RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    /**
     * TOTP 코드 검증
     *
     * @param secret TOTP 시크릿 키
     * @param code 사용자가 입력한 코드
     * @return 코드가 유효하면 true
     */
    public boolean verifyCode(String secret, int code) {
        return googleAuthenticator.authorize(secret, code);
    }

    /**
     * 코드 자릿수 반환
     */
    public int getCodeDigits() {
        return config.getCodeDigits();
    }
}

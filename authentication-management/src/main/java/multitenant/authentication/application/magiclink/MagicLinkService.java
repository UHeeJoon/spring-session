package multitenant.authentication.application.magiclink;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import org.springframework.stereotype.Service;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.Random;

/**
 * Magic Link 인증 서비스
 *
 * <p>이메일 기반 passwordless 인증을 제공합니다.</p>
 *
 * @since Phase 2
 */
@Service
public class MagicLinkService {

    private static final Duration TOKEN_VALIDITY = Duration.ofMinutes(15);
    private static final Random RANDOM = new SecureRandom();

    private final Algorithm algorithm;
    private final JWTVerifier verifier;

    public MagicLinkService() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            KeyPair keyPair = keyPairGenerator.generateKeyPair();

            RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
            RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

            this.algorithm = Algorithm.RSA256(publicKey, privateKey);
            this.verifier = JWT.require(algorithm)
                    .withIssuer("authentication-service")
                    .build();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to initialize Magic Link service", e);
        }
    }

    /**
     * Magic Link 토큰 생성
     *
     * @param tenantId 테넌트 ID
     * @param userId 사용자 ID
     * @param email 이메일 주소
     * @param purpose 목적 (LOGIN, REAUTHENTICATION 등)
     * @return Magic Link 토큰 정보
     */
    public MagicLinkToken createToken(
            String tenantId,
            String userId,
            String email,
            String purpose
    ) {
        Instant now = Instant.now();
        Instant expiresAt = now.plus(TOKEN_VALIDITY);
        String verificationCode = generateVerificationCode();

        String token = JWT.create()
                .withIssuer("authentication-service")
                .withSubject(userId)
                .withClaim("tenantId", tenantId)
                .withClaim("email", email)
                .withClaim("purpose", purpose)
                .withClaim("verificationCode", verificationCode)
                .withIssuedAt(Date.from(now))
                .withExpiresAt(Date.from(expiresAt))
                .sign(algorithm);

        return new MagicLinkToken(token, verificationCode, expiresAt);
    }

    /**
     * Magic Link 토큰 검증
     *
     * @param token JWT 토큰
     * @return 검증 성공 시 사용자 ID
     * @throws JWTVerificationException 검증 실패 시
     */
    public String verifyToken(String token) {
        try {
            DecodedJWT jwt = verifier.verify(token);
            return jwt.getSubject();
        } catch (JWTVerificationException e) {
            throw new IllegalArgumentException("Invalid or expired magic link token", e);
        }
    }

    /**
     * 토큰에서 테넌트 ID 추출
     */
    public String getTenantId(String token) {
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getClaim("tenantId").asString();
    }

    /**
     * 토큰에서 이메일 추출
     */
    public String getEmail(String token) {
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getClaim("email").asString();
    }

    /**
     * 토큰에서 목적 추출
     */
    public String getPurpose(String token) {
        DecodedJWT jwt = JWT.decode(token);
        return jwt.getClaim("purpose").asString();
    }

    /**
     * 6자리 검증 코드 생성
     */
    private String generateVerificationCode() {
        int code = RANDOM.nextInt(900000) + 100000; // 100000 ~ 999999
        return String.valueOf(code);
    }

    /**
     * Magic Link URL 생성
     *
     * @param baseUrl 기본 URL (예: https://example.com)
     * @param token JWT 토큰
     * @return Magic Link URL
     */
    public String createMagicLinkUrl(String baseUrl, String token) {
        return baseUrl + "/auth/magic-link/verify?token=" + token;
    }
}

package multitenant.authentication.application;

import multitenant.authentication.application.magiclink.MagicLinkService;
import multitenant.authentication.application.magiclink.MagicLinkToken;
import multitenant.authentication.application.passkey.PasskeyRegistrationRequest;
import multitenant.authentication.application.passkey.PasskeyService;
import multitenant.authentication.application.totp.QrCodeService;
import multitenant.authentication.application.totp.TotpService;
import multitenant.authentication.application.totp.TotpSetupData;
import multitenant.authentication.domain.AuthenticationAttempt;
import multitenant.authentication.domain.AuthenticationMethod;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.UserAuthenticationCredential;
import multitenant.authentication.infrastructure.AuthenticationAttemptRepository;
import multitenant.authentication.infrastructure.UserAuthenticationCredentialRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;

/**
 * 통합 MFA (Multi-Factor Authentication) 서비스
 *
 * <p>TOTP, Passkey, Magic Link 등 다양한 인증 방법을 통합 관리합니다.</p>
 *
 * @since Phase 2
 */
@Service
@Transactional
public class MfaService {

    private final TotpService totpService;
    private final QrCodeService qrCodeService;
    private final PasskeyService passkeyService;
    private final MagicLinkService magicLinkService;
    private final UserAuthenticationCredentialRepository credentialRepository;
    private final AuthenticationAttemptRepository attemptRepository;

    public MfaService(
            TotpService totpService,
            QrCodeService qrCodeService,
            PasskeyService passkeyService,
            MagicLinkService magicLinkService,
            UserAuthenticationCredentialRepository credentialRepository,
            AuthenticationAttemptRepository attemptRepository
    ) {
        this.totpService = totpService;
        this.qrCodeService = qrCodeService;
        this.passkeyService = passkeyService;
        this.magicLinkService = magicLinkService;
        this.credentialRepository = credentialRepository;
        this.attemptRepository = attemptRepository;
    }

    /**
     * 사용자의 활성화된 인증 방법 조회
     */
    @Transactional(readOnly = true)
    public List<UserAuthenticationCredential> getEnabledCredentials(String tenantId, String userId) {
        return credentialRepository.findByTenantIdAndUserIdAndEnabledTrue(tenantId, userId);
    }

    /**
     * TOTP 설정 시작
     */
    public TotpSetupData startTotpSetup(
            String tenantId,
            String userId,
            String accountName,
            String issuer
    ) {
        return totpService.createCredentials(accountName, issuer);
    }

    /**
     * TOTP QR 코드 생성
     */
    public String generateTotpQrCode(String otpAuthUri) {
        return qrCodeService.generateDataUri(otpAuthUri);
    }

    /**
     * TOTP 등록 완료
     */
    public void completeTotpSetup(
            String tenantId,
            String userId,
            String secret,
            int verificationCode,
            String label
    ) {
        // TOTP 코드 검증
        if (!totpService.verifyCode(secret, verificationCode)) {
            recordAttempt(tenantId, userId, AuthenticationMethod.TOTP,
                         AuthenticationTrigger.LOGIN, false, "Invalid TOTP code", null, null);
            throw new IllegalArgumentException("Invalid TOTP code");
        }

        // 인증 정보 저장 (시크릿은 암호화해야 함 - 여기서는 간단히 저장)
        String credentialData = "{\"secret\":\"" + secret + "\"}";
        UserAuthenticationCredential credential = UserAuthenticationCredential.create(
                tenantId, userId, AuthenticationMethod.TOTP, label, credentialData
        );
        credentialRepository.save(credential);

        // 성공 기록
        recordAttempt(tenantId, userId, AuthenticationMethod.TOTP,
                     AuthenticationTrigger.LOGIN, true, null, null, null);
    }

    /**
     * TOTP 코드 검증
     */
    public boolean verifyTotpCode(
            String tenantId,
            String userId,
            int code,
            AuthenticationTrigger trigger
    ) {
        Optional<UserAuthenticationCredential> credentialOpt =
                credentialRepository.findByTenantIdAndUserIdAndMethod(
                        tenantId, userId, AuthenticationMethod.TOTP
                );

        if (credentialOpt.isEmpty() || !credentialOpt.get().isEnabled()) {
            recordAttempt(tenantId, userId, AuthenticationMethod.TOTP, trigger,
                         false, "No TOTP credential found", null, null);
            return false;
        }

        UserAuthenticationCredential credential = credentialOpt.get();
        // credentialData에서 시크릿 추출 (실제로는 복호화 필요)
        String secret = extractSecret(credential.getCredentialData());

        boolean valid = totpService.verifyCode(secret, code);

        if (valid) {
            credential.markUsed();
            credentialRepository.save(credential);
            recordAttempt(tenantId, userId, AuthenticationMethod.TOTP, trigger,
                         true, null, null, null);
        } else {
            recordAttempt(tenantId, userId, AuthenticationMethod.TOTP, trigger,
                         false, "Invalid TOTP code", null, null);
        }

        return valid;
    }

    /**
     * Passkey 등록 옵션 생성
     */
    public PasskeyRegistrationRequest createPasskeyRegistrationOptions(
            String tenantId,
            String userId,
            String userName,
            String userDisplayName,
            String rpId,
            String rpName
    ) {
        return passkeyService.createRegistrationOptions(rpId, rpName, userId, userName, userDisplayName);
    }

    /**
     * Magic Link 생성
     */
    public MagicLinkToken createMagicLink(
            String tenantId,
            String userId,
            String email,
            String purpose
    ) {
        return magicLinkService.createToken(tenantId, userId, email, purpose);
    }

    /**
     * Magic Link 검증
     */
    public boolean verifyMagicLink(
            String token,
            AuthenticationTrigger trigger,
            String ipAddress,
            String userAgent
    ) {
        try {
            String userId = magicLinkService.verifyToken(token);
            String tenantId = magicLinkService.getTenantId(token);

            recordAttempt(tenantId, userId, AuthenticationMethod.MAGIC_LINK, trigger,
                         true, null, ipAddress, userAgent);
            return true;
        } catch (Exception e) {
            recordAttempt(null, null, AuthenticationMethod.MAGIC_LINK, trigger,
                         false, e.getMessage(), ipAddress, userAgent);
            return false;
        }
    }

    /**
     * 인증 시도 기록
     */
    private void recordAttempt(
            String tenantId,
            String userId,
            AuthenticationMethod method,
            AuthenticationTrigger trigger,
            boolean success,
            String failureReason,
            String ipAddress,
            String userAgent
    ) {
        AuthenticationAttempt attempt = success
                ? AuthenticationAttempt.success(tenantId, userId, method, trigger, ipAddress, userAgent)
                : AuthenticationAttempt.failure(tenantId, userId, method, trigger, failureReason, ipAddress, userAgent);

        attemptRepository.save(attempt);
    }

    /**
     * credential_data JSON에서 시크릿 추출
     * 실제 구현에서는 JSON 파싱 및 복호화 필요
     */
    private String extractSecret(String credentialData) {
        // 간단한 구현: {"secret":"VALUE"} 형태에서 추출
        return credentialData.replace("{\"secret\":\"", "").replace("\"}", "");
    }
}

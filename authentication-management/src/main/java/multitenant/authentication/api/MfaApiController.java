package multitenant.authentication.api;

import jakarta.validation.Valid;
import multitenant.authentication.api.dto.*;
import multitenant.authentication.application.MfaService;
import multitenant.authentication.application.magiclink.MagicLinkToken;
import multitenant.authentication.application.totp.TotpSetupData;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.UserAuthenticationCredential;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * MFA (Multi-Factor Authentication) REST API Controller
 *
 * @since Phase 3
 */
@RestController
@RequestMapping("/api/mfa")
public class MfaApiController {

    private final MfaService mfaService;

    public MfaApiController(MfaService mfaService) {
        this.mfaService = mfaService;
    }

    /**
     * 사용자의 활성화된 인증 방법 조회
     *
     * GET /api/mfa/credentials/{tenantId}/{userId}
     */
    @GetMapping("/credentials/{tenantId}/{userId}")
    public ResponseEntity<List<UserAuthenticationCredential>> getCredentials(
            @PathVariable String tenantId,
            @PathVariable String userId
    ) {
        List<UserAuthenticationCredential> credentials = mfaService.getEnabledCredentials(tenantId, userId);
        return ResponseEntity.ok(credentials);
    }

    /**
     * TOTP 설정 시작
     *
     * POST /api/mfa/totp/setup
     */
    @PostMapping("/totp/setup")
    public ResponseEntity<TotpSetupResponse> setupTotp(
            @RequestParam String tenantId,
            @RequestParam String userId,
            @RequestParam String accountName,
            @RequestParam String issuer
    ) {
        TotpSetupData setupData = mfaService.startTotpSetup(tenantId, userId, accountName, issuer);
        String qrCode = mfaService.generateTotpQrCode(setupData.otpAuthUri());

        TotpSetupResponse response = new TotpSetupResponse(
                setupData.secret(),
                setupData.otpAuthUri(),
                qrCode,
                setupData.deeplinkToken(),
                8 // code digits
        );

        return ResponseEntity.ok(response);
    }

    /**
     * TOTP 등록 완료
     *
     * POST /api/mfa/totp/complete
     */
    @PostMapping("/totp/complete")
    public ResponseEntity<Map<String, String>> completeTotp(
            @RequestParam String tenantId,
            @RequestParam String userId,
            @RequestParam String secret,
            @RequestParam int verificationCode,
            @RequestParam String label
    ) {
        mfaService.completeTotpSetup(tenantId, userId, secret, verificationCode, label);
        return ResponseEntity.ok(Map.of("message", "TOTP registration completed successfully"));
    }

    /**
     * TOTP 코드 검증
     *
     * POST /api/mfa/totp/verify
     */
    @PostMapping("/totp/verify")
    public ResponseEntity<Map<String, Boolean>> verifyTotp(
            @Valid @RequestBody TotpVerifyRequest request
    ) {
        boolean valid = mfaService.verifyTotpCode(
                request.tenantId(),
                request.userId(),
                request.code(),
                AuthenticationTrigger.LOGIN
        );

        return ResponseEntity.ok(Map.of("valid", valid));
    }

    /**
     * Magic Link 생성
     *
     * POST /api/mfa/magic-link/create
     */
    @PostMapping("/magic-link/create")
    public ResponseEntity<MagicLinkResponse> createMagicLink(
            @Valid @RequestBody MagicLinkRequest request
    ) {
        MagicLinkToken token = mfaService.createMagicLink(
                request.tenantId(),
                request.userId(),
                request.email(),
                request.purpose()
        );

        String baseUrl = "http://localhost:8080"; // TODO: 설정에서 가져오기
        String magicLinkUrl = baseUrl + "/auth/magic-link/verify?token=" + token.token();

        MagicLinkResponse response = new MagicLinkResponse(
                token.token(),
                magicLinkUrl,
                token.verificationCode(),
                token.expiresAt()
        );

        return ResponseEntity.ok(response);
    }

    /**
     * Magic Link 검증
     *
     * POST /api/mfa/magic-link/verify
     */
    @PostMapping("/magic-link/verify")
    public ResponseEntity<Map<String, Boolean>> verifyMagicLink(
            @RequestParam String token,
            @RequestHeader(value = "X-Forwarded-For", required = false) String ipAddress,
            @RequestHeader(value = "User-Agent", required = false) String userAgent
    ) {
        boolean valid = mfaService.verifyMagicLink(
                token,
                AuthenticationTrigger.LOGIN,
                ipAddress != null ? ipAddress : "unknown",
                userAgent != null ? userAgent : "unknown"
        );

        return ResponseEntity.ok(Map.of("valid", valid));
    }

    /**
     * 헬스 체크
     *
     * GET /api/mfa/health
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of(
                "status", "UP",
                "service", "MFA Authentication Service",
                "version", "1.0.0"
        ));
    }
}

package multitenant.security.web;

import jakarta.servlet.http.HttpSession;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.service.SecurityLevelService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/**
 * 재인증 컨트롤러.
 *
 * <p>보안 레벨이 HIGH일 때 사용자에게 추가 인증을 요구합니다.</p>
 *
 * <h3>재인증 플로우</h3>
 * <ol>
 *   <li>SessionPolicyFilter에서 HIGH 보안 레벨 감지</li>
 *   <li>/reauth로 리다이렉트</li>
 *   <li>사용자가 추가 인증 수단 제공 (이메일/TOTP/WebAuthn)</li>
 *   <li>검증 성공 시 보안 레벨 임시 강등</li>
 *   <li>원래 요청 URL로 리다이렉트</li>
 * </ol>
 *
 * @since Phase 2
 */
@Slf4j
@Controller
@RequestMapping("/reauth")
@RequiredArgsConstructor
public class ReauthenticationController {

    private final SecurityLevelService securityLevelService;

    /**
     * 재인증 페이지를 표시합니다.
     *
     * @param methods 필요한 인증 수단 (콤마 구분)
     * @param error 인증 실패 여부
     * @param session 현재 세션
     * @param model 뷰 모델
     * @return 재인증 페이지 뷰 이름
     */
    @GetMapping
    public String showReauthPage(
            @RequestParam(required = false) String methods,
            @RequestParam(required = false) Boolean error,
            HttpSession session,
            Model model) {

        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");

        if (tenantId == null || userId == null) {
            log.warn("재인증 요청이지만 세션에 사용자 정보 없음");
            return "redirect:/login";
        }

        // 현재 보안 레벨 확인
        SecurityLevel currentLevel = securityLevelService.resolveSecurityLevel(tenantId, userId);
        if (currentLevel != SecurityLevel.HIGH) {
            log.info("보안 레벨이 HIGH가 아니므로 재인증 불필요: level={}", currentLevel);
            String originalUrl = (String) session.getAttribute("REAUTH_ORIGINAL_URL");
            return "redirect:" + (originalUrl != null ? originalUrl : "/");
        }

        // 필요한 인증 수단 파싱
        List<String> requiredMethods = methods != null && !methods.isBlank()
                ? List.of(methods.split(","))
                : List.of("email", "totp");

        model.addAttribute("requiredMethods", requiredMethods);
        model.addAttribute("error", error != null && error);
        model.addAttribute("userId", userId);

        log.info("재인증 페이지 표시: tenant={}, userId={}, methods={}",
                tenantId, userId, requiredMethods);

        return "reauth";
    }

    /**
     * 재인증을 처리합니다.
     *
     * <p>현재는 간단한 구현으로, 실제 프로덕션에서는
     * 각 인증 수단에 대한 실제 검증 로직이 필요합니다.</p>
     *
     * @param method 인증 수단 (email, totp, webauthn)
     * @param code 인증 코드
     * @param session 현재 세션
     * @param redirectAttributes 리다이렉트 속성
     * @return 리다이렉트 URL
     */
    @PostMapping("/verify")
    public String verifyReauth(
            @RequestParam String method,
            @RequestParam String code,
            HttpSession session,
            RedirectAttributes redirectAttributes) {

        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");

        if (tenantId == null || userId == null) {
            log.warn("재인증 검증 시도이지만 세션에 사용자 정보 없음");
            return "redirect:/login";
        }

        log.info("재인증 시도: tenant={}, userId={}, method={}", tenantId, userId, method);

        // 실제 인증 검증 (현재는 간단한 구현)
        boolean verified = verifyAuthenticationMethod(method, code, tenantId, userId);

        if (!verified) {
            log.warn("재인증 실패: tenant={}, userId={}, method={}", tenantId, userId, method);
            redirectAttributes.addAttribute("error", true);
            return "redirect:/reauth";
        }

        // 재인증 성공: 보안 레벨 임시 강등 (재인증 완료 플래그 설정)
        session.setAttribute("REAUTH_COMPLETED_AT", System.currentTimeMillis());
        session.removeAttribute("REAUTH_REQUIRED");
        session.removeAttribute("REAUTH_METHODS");

        log.info("재인증 성공: tenant={}, userId={}, method={}", tenantId, userId, method);

        // 원래 요청 URL로 리다이렉트
        String originalUrl = (String) session.getAttribute("REAUTH_ORIGINAL_URL");
        session.removeAttribute("REAUTH_ORIGINAL_URL");

        return "redirect:" + (originalUrl != null ? originalUrl : "/");
    }

    /**
     * 인증 수단을 검증합니다.
     *
     * <p>현재는 간단한 구현으로, 프로덕션에서는 실제 검증 로직이 필요합니다:</p>
     * <ul>
     *   <li>email: 이메일로 발송된 OTP 검증</li>
     *   <li>totp: Google Authenticator 등 TOTP 앱 코드 검증</li>
     *   <li>webauthn: WebAuthn (FIDO2) 챌린지-응답 검증</li>
     * </ul>
     *
     * @param method 인증 수단
     * @param code 인증 코드
     * @param tenantId 테넌트 ID
     * @param userId 사용자 ID
     * @return 검증 성공 여부
     */
    private boolean verifyAuthenticationMethod(String method, String code,
                                                 String tenantId, String userId) {
        // TODO: 실제 인증 검증 로직 구현
        // 현재는 테스트용으로 "123456"을 받으면 성공
        if ("123456".equals(code)) {
            log.info("재인증 검증 성공 (테스트 코드): method={}", method);
            return true;
        }

        // 실제 구현 예시:
        // switch (method) {
        //     case "email":
        //         return emailOtpService.verify(tenantId, userId, code);
        //     case "totp":
        //         return totpService.verify(tenantId, userId, code);
        //     case "webauthn":
        //         return webauthnService.verify(tenantId, userId, code);
        //     default:
        //         return false;
        // }

        return false;
    }
}

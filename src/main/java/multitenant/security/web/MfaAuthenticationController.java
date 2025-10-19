package multitenant.security.web;

import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import multitenant.authentication.application.AuthenticationPolicyService;
import multitenant.authentication.application.MfaService;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.UserAuthenticationCredential;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.List;

/**
 * MFA 인증 Controller (로그인 후 MFA 인증 요구 시)
 *
 * @since Phase 4.2
 */
@Controller
@RequestMapping("/mfa")
@RequiredArgsConstructor
public class MfaAuthenticationController {

    private final MfaService mfaService;
    private final AuthenticationPolicyService policyService;

    /**
     * MFA 인증 화면
     */
    @GetMapping("/authenticate")
    public String mfaAuthenticatePage(HttpSession session, Model model) {
        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");
        String trigger = (String) session.getAttribute("MFA_TRIGGER");

        if (tenantId == null || userId == null) {
            return "redirect:/login?error=no_session";
        }

        // 사용자가 등록한 인증 방법 조회
        List<UserAuthenticationCredential> credentials = mfaService.getEnabledCredentials(tenantId, userId);

        model.addAttribute("tenantId", tenantId);
        model.addAttribute("userId", userId);
        model.addAttribute("credentials", credentials);
        model.addAttribute("trigger", trigger != null ? trigger : "LOGIN");

        return "mfa/authenticate";
    }

    /**
     * TOTP 코드 검증 (인증용)
     */
    @PostMapping("/verify-totp")
    public String verifyTotp(
            @RequestParam int code,
            HttpSession session,
            RedirectAttributes redirectAttributes
    ) {
        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");
        String triggerStr = (String) session.getAttribute("MFA_TRIGGER");

        if (tenantId == null || userId == null) {
            return "redirect:/login?error=no_session";
        }

        AuthenticationTrigger trigger = triggerStr != null ?
                AuthenticationTrigger.valueOf(triggerStr) : AuthenticationTrigger.LOGIN;

        try {
            boolean valid = mfaService.verifyTotpCode(tenantId, userId, code, trigger);

            if (valid) {
                // MFA 인증 성공
                session.setAttribute("MFA_AUTHENTICATED", true);
                session.removeAttribute("MFA_TRIGGER");
                session.removeAttribute("MFA_REQUIRED_LEVEL");

                redirectAttributes.addFlashAttribute("successMessage", "MFA 인증에 성공했습니다.");
                return "redirect:/home";
            } else {
                redirectAttributes.addFlashAttribute("errorMessage", "인증 코드가 올바르지 않습니다.");
                return "redirect:/mfa/authenticate";
            }
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "인증 실패: " + e.getMessage());
            return "redirect:/mfa/authenticate";
        }
    }

    /**
     * Magic Link 인증 검증
     */
    @GetMapping("/verify-magic-link")
    public String verifyMagicLink(
            @RequestParam String token,
            @RequestHeader(value = "X-Forwarded-For", required = false) String ipAddress,
            @RequestHeader(value = "User-Agent", required = false) String userAgent,
            HttpSession session,
            RedirectAttributes redirectAttributes
    ) {
        String triggerStr = (String) session.getAttribute("MFA_TRIGGER");
        AuthenticationTrigger trigger = triggerStr != null ?
                AuthenticationTrigger.valueOf(triggerStr) : AuthenticationTrigger.LOGIN;

        try {
            boolean valid = mfaService.verifyMagicLink(
                    token,
                    trigger,
                    ipAddress != null ? ipAddress : "unknown",
                    userAgent != null ? userAgent : "unknown"
            );

            if (valid) {
                // MFA 인증 성공
                session.setAttribute("MFA_AUTHENTICATED", true);
                session.removeAttribute("MFA_TRIGGER");
                session.removeAttribute("MFA_REQUIRED_LEVEL");

                redirectAttributes.addFlashAttribute("successMessage", "Magic Link 인증에 성공했습니다.");
                return "redirect:/home";
            } else {
                redirectAttributes.addFlashAttribute("errorMessage", "Magic Link가 유효하지 않습니다.");
                return "redirect:/mfa/authenticate";
            }
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "인증 실패: " + e.getMessage());
            return "redirect:/mfa/authenticate";
        }
    }

    /**
     * MFA 인증 건너뛰기 (개발/테스트용)
     */
    @PostMapping("/skip")
    public String skipMfa(HttpSession session, RedirectAttributes redirectAttributes) {
        session.setAttribute("MFA_AUTHENTICATED", true);
        session.removeAttribute("MFA_TRIGGER");
        session.removeAttribute("MFA_REQUIRED_LEVEL");

        redirectAttributes.addFlashAttribute("successMessage", "MFA 인증을 건너뛰었습니다 (개발 모드).");
        return "redirect:/home";
    }
}

package multitenant.security.web;

import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import multitenant.authentication.application.MfaService;
import multitenant.authentication.application.totp.TotpSetupData;
import multitenant.authentication.domain.UserAuthenticationCredential;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.List;

/**
 * MFA 설정 UI Controller
 *
 * @since Phase 3.3
 */
@Controller
@RequestMapping("/mfa")
@RequiredArgsConstructor
public class MfaController {

    private final MfaService mfaService;

    /**
     * MFA 설정 화면
     */
    @GetMapping("/setup")
    public String mfaSetupPage(HttpSession session, Model model) {
        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");

        if (tenantId == null || userId == null) {
            return "redirect:/login?error=no_session";
        }

        // 현재 등록된 인증 방법 조회
        List<UserAuthenticationCredential> credentials = mfaService.getEnabledCredentials(tenantId, userId);

        model.addAttribute("tenantId", tenantId);
        model.addAttribute("userId", userId);
        model.addAttribute("credentials", credentials);

        return "mfa/setup";
    }

    /**
     * TOTP 설정 시작
     */
    @PostMapping("/totp/start")
    public String startTotpSetup(
            @RequestParam String tenantId,
            @RequestParam String userId,
            @RequestParam String label,
            HttpSession session,
            Model model
    ) {
        try {
            String accountName = userId + "@" + tenantId;
            String issuer = "OctaTco SSO";

            TotpSetupData setupData = mfaService.startTotpSetup(tenantId, userId, accountName, issuer);
            String qrCode = mfaService.generateTotpQrCode(setupData.otpAuthUri());

            // 세션에 임시 저장
            session.setAttribute("TOTP_SECRET", setupData.secret());

            model.addAttribute("tenantId", tenantId);
            model.addAttribute("userId", userId);
            model.addAttribute("label", label);
            model.addAttribute("secret", setupData.secret());
            model.addAttribute("qrCode", qrCode);
            model.addAttribute("otpAuthUri", setupData.otpAuthUri());

            return "mfa/totp-setup";
        } catch (Exception e) {
            model.addAttribute("errorMessage", "TOTP 설정 시작 실패: " + e.getMessage());
            return "redirect:/mfa/setup?error=" + e.getMessage();
        }
    }

    /**
     * TOTP 설정 완료
     */
    @PostMapping("/totp/complete")
    public String completeTotpSetup(
            @RequestParam String tenantId,
            @RequestParam String userId,
            @RequestParam String label,
            @RequestParam int verificationCode,
            HttpSession session,
            RedirectAttributes redirectAttributes
    ) {
        try {
            String secret = (String) session.getAttribute("TOTP_SECRET");
            if (secret == null) {
                redirectAttributes.addFlashAttribute("errorMessage", "세션이 만료되었습니다. 다시 시도해주세요.");
                return "redirect:/mfa/setup";
            }

            mfaService.completeTotpSetup(tenantId, userId, secret, verificationCode, label);

            // 세션에서 임시 secret 제거
            session.removeAttribute("TOTP_SECRET");

            redirectAttributes.addFlashAttribute("successMessage", "TOTP 인증이 성공적으로 등록되었습니다.");
            return "redirect:/mfa/setup";
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "TOTP 등록 실패: " + e.getMessage());
            return "redirect:/mfa/setup";
        }
    }

    /**
     * Magic Link 생성
     */
    @PostMapping("/magic-link/create")
    public String createMagicLink(
            @RequestParam String tenantId,
            @RequestParam String userId,
            @RequestParam String email,
            RedirectAttributes redirectAttributes
    ) {
        try {
            mfaService.createMagicLink(tenantId, userId, email, "SETUP");
            redirectAttributes.addFlashAttribute("successMessage", "인증 링크가 이메일로 발송되었습니다.");
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "Magic Link 생성 실패: " + e.getMessage());
        }
        return "redirect:/mfa/setup";
    }
}

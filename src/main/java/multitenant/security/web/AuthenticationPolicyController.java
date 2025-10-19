package multitenant.security.web;

import lombok.RequiredArgsConstructor;
import multitenant.authentication.application.AuthenticationPolicyService;
import multitenant.authentication.application.MfaService;
import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.PolicyStatus;
import multitenant.authentication.domain.UserAuthenticationCredential;
import multitenant.security.securitylevel.SecurityLevel;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.List;

/**
 * 인증 정책 관리 UI Controller
 *
 * @since Phase 3.3
 */
@Controller
@RequestMapping("/admin/authentication-policies")
@RequiredArgsConstructor
public class AuthenticationPolicyController {

    private final AuthenticationPolicyService policyService;
    private final MfaService mfaService;

    /**
     * 인증 정책 관리 화면
     */
    @GetMapping
    public String policiesPage(Model model) {
        List<AuthenticationPolicy> policies = policyService.getAllPolicies();
        model.addAttribute("policies", policies);
        model.addAttribute("triggerTypes", AuthenticationTrigger.values());
        model.addAttribute("securityLevels", SecurityLevel.values());
        model.addAttribute("policyStatuses", PolicyStatus.values());
        return "admin/authentication-policies";
    }

    /**
     * 정책 생성 폼
     */
    @GetMapping("/new")
    public String newPolicyForm(Model model) {
        model.addAttribute("triggerTypes", AuthenticationTrigger.values());
        model.addAttribute("securityLevels", SecurityLevel.values());
        return "admin/authentication-policy-form";
    }

    /**
     * 정책 수정 폼
     */
    @GetMapping("/{id}/edit")
    public String editPolicyForm(@PathVariable Long id, Model model) {
        AuthenticationPolicy policy = policyService.getPolicyById(id);
        model.addAttribute("policy", policy);
        model.addAttribute("triggerTypes", AuthenticationTrigger.values());
        model.addAttribute("securityLevels", SecurityLevel.values());
        return "admin/authentication-policy-form";
    }

    /**
     * 정책 생성 처리
     */
    @PostMapping
    public String createPolicy(
            @RequestParam String name,
            @RequestParam String description,
            @RequestParam Integer policyOrder,
            @RequestParam AuthenticationTrigger triggerType,
            @RequestParam(required = false) SecurityLevel requiredSecurityLevel,
            @RequestParam String authenticationRequirements,
            RedirectAttributes redirectAttributes
    ) {
        try {
            policyService.createPolicy(
                    name,
                    description,
                    policyOrder,
                    triggerType,
                    requiredSecurityLevel,
                    authenticationRequirements,
                    1L // TODO: Get from security context
            );
            redirectAttributes.addFlashAttribute("successMessage", "정책이 생성되었습니다.");
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "정책 생성 실패: " + e.getMessage());
        }
        return "redirect:/admin/authentication-policies";
    }

    /**
     * 정책 수정 처리
     */
    @PostMapping("/{id}/update")
    public String updatePolicy(
            @PathVariable Long id,
            @RequestParam String name,
            @RequestParam String description,
            @RequestParam Integer policyOrder,
            @RequestParam AuthenticationTrigger triggerType,
            @RequestParam(required = false) SecurityLevel requiredSecurityLevel,
            @RequestParam String authenticationRequirements,
            RedirectAttributes redirectAttributes
    ) {
        try {
            policyService.updatePolicy(
                    id,
                    name,
                    description,
                    policyOrder,
                    triggerType,
                    requiredSecurityLevel,
                    authenticationRequirements,
                    1L // TODO: Get from security context
            );
            redirectAttributes.addFlashAttribute("successMessage", "정책이 수정되었습니다.");
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "정책 수정 실패: " + e.getMessage());
        }
        return "redirect:/admin/authentication-policies";
    }

    /**
     * 정책 삭제
     */
    @PostMapping("/{id}/delete")
    public String deletePolicy(@PathVariable Long id, RedirectAttributes redirectAttributes) {
        try {
            policyService.deletePolicy(id);
            redirectAttributes.addFlashAttribute("successMessage", "정책이 삭제되었습니다.");
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "정책 삭제 실패: " + e.getMessage());
        }
        return "redirect:/admin/authentication-policies";
    }

    /**
     * 정책 활성화/비활성화 토글
     */
    @PostMapping("/{id}/toggle")
    public String togglePolicy(@PathVariable Long id, RedirectAttributes redirectAttributes) {
        try {
            AuthenticationPolicy policy = policyService.getPolicyById(id);
            if (policy.isActive()) {
                policyService.deactivatePolicy(id);
                redirectAttributes.addFlashAttribute("successMessage", "정책이 비활성화되었습니다.");
            } else {
                policyService.activatePolicy(id);
                redirectAttributes.addFlashAttribute("successMessage", "정책이 활성화되었습니다.");
            }
        } catch (Exception e) {
            redirectAttributes.addFlashAttribute("errorMessage", "정책 상태 변경 실패: " + e.getMessage());
        }
        return "redirect:/admin/authentication-policies";
    }
}

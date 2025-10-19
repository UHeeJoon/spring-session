package multitenant.authentication.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.authentication.application.AuthenticationPolicyService;
import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.service.SecurityLevelService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/**
 * MFA 인증 필터
 *
 * <p>로그인 성공 후 또는 보안 레벨 변경 시 MFA 인증이 필요한지 확인합니다.</p>
 *
 * @since Phase 4.1
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class MfaAuthenticationFilter extends OncePerRequestFilter {

    private final AuthenticationPolicyService policyService;
    private final SecurityLevelService securityLevelService;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        HttpSession session = request.getSession(false);

        // 인증되지 않았거나 세션이 없으면 패스
        if (authentication == null || !authentication.isAuthenticated() || session == null) {
            filterChain.doFilter(request, response);
            return;
        }

        // MFA 인증 제외 경로
        String requestUri = request.getRequestURI();
        if (shouldSkipMfaCheck(requestUri)) {
            filterChain.doFilter(request, response);
            return;
        }

        // 이미 MFA 인증 완료한 경우
        Boolean mfaAuthenticated = (Boolean) session.getAttribute("MFA_AUTHENTICATED");
        if (Boolean.TRUE.equals(mfaAuthenticated)) {
            filterChain.doFilter(request, response);
            return;
        }

        // MFA 인증 필요 여부 확인
        String tenantId = (String) session.getAttribute("tenantId");
        String userId = (String) session.getAttribute("userId");

        if (tenantId == null || userId == null) {
            filterChain.doFilter(request, response);
            return;
        }

        // 현재 보안 레벨 조회
        SecurityLevel currentSecurityLevel = securityLevelService.resolveSecurityLevel(tenantId, userId);

        // LOGIN 트리거에 대한 활성 정책 조회
        List<AuthenticationPolicy> loginPolicies = policyService.getActivePoliciesByTrigger(AuthenticationTrigger.LOGIN);

        // 적용 가능한 정책이 있는지 확인
        boolean mfaRequired = loginPolicies.stream()
                .anyMatch(policy -> policyApplies(policy, currentSecurityLevel));

        if (mfaRequired) {
            log.info("MFA authentication required for user {} in tenant {}", userId, tenantId);

            // MFA 트리거 세션에 저장
            session.setAttribute("MFA_TRIGGER", AuthenticationTrigger.LOGIN.name());
            session.setAttribute("MFA_REQUIRED_LEVEL", currentSecurityLevel.name());

            // MFA 인증 페이지로 리다이렉트
            response.sendRedirect("/mfa/authenticate");
            return;
        }

        // MFA 불필요 - 인증 완료로 표시
        session.setAttribute("MFA_AUTHENTICATED", true);
        filterChain.doFilter(request, response);
    }

    /**
     * MFA 체크를 건너뛸 경로 확인
     */
    private boolean shouldSkipMfaCheck(String requestUri) {
        return requestUri.startsWith("/login") ||
               requestUri.startsWith("/logout") ||
               requestUri.startsWith("/mfa/") ||
               requestUri.startsWith("/api/mfa/") ||
               requestUri.startsWith("/css/") ||
               requestUri.startsWith("/js/") ||
               requestUri.startsWith("/images/") ||
               requestUri.startsWith("/favicon.ico") ||
               requestUri.startsWith("/error");
    }

    /**
     * 정책이 현재 보안 레벨에 적용되는지 확인
     */
    private boolean policyApplies(AuthenticationPolicy policy, SecurityLevel currentLevel) {
        // 정책에 요구 보안 레벨이 없으면 항상 적용
        if (policy.getRequiredSecurityLevel() == null) {
            return true;
        }

        // 현재 레벨이 요구 레벨 이상인 경우 적용
        return currentLevel != null &&
               currentLevel.ordinal() >= policy.getRequiredSecurityLevel().ordinal();
    }
}

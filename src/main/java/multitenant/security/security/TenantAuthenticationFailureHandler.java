package multitenant.security.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.common.LoginAttemptService;
import multitenant.security.common.TrustedIpAddressResolver;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;

/**
 * 인증 실패 핸들러.
 *
 * <p>로그인 실패 시 실패 횟수를 기록하고 브루트포스 공격을 방어합니다.</p>
 *
 * @since Phase 2
 */
@Slf4j
@RequiredArgsConstructor
public class TenantAuthenticationFailureHandler implements AuthenticationFailureHandler {

    private final LoginAttemptService loginAttemptService;
    private final TrustedIpAddressResolver trustedIpAddressResolver;

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                         AuthenticationException exception)
        throws IOException, ServletException {

        String username = request.getParameter("username");
        String ipAddress = trustedIpAddressResolver.resolve(request);

        // 테넌트 ID는 로그인 전에는 알 수 없으므로 null 전달
        // 향후 username에서 추출하거나 별도 필드로 받을 수 있음
        loginAttemptService.loginFailed(username, ipAddress, null);

        int remainingAttempts = loginAttemptService.getRemainingAttempts(username);

        log.warn("로그인 실패: username={}, ip={}, remaining={}",
            username, ipAddress, remainingAttempts);

        // 로그인 페이지로 리다이렉트 (에러 메시지와 남은 시도 횟수 포함)
        String redirectUrl = "/login?error=true&remaining=" + remainingAttempts;

        if (remainingAttempts == 0) {
            redirectUrl = "/login?error=true&blocked=true";
        }

        response.sendRedirect(redirectUrl);
    }
}

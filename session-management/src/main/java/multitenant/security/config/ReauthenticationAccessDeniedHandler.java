package multitenant.security.config;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

/**
 * 보안 레벨 상승으로 인한 재인증 요구 시 /reauth로 리다이렉트합니다.
 *
 * <p>일반적인 Access Denied는 403 페이지로 이동하지만,
 * 세션에 "REAUTH_REQUIRED" 플래그가 있으면 재인증 페이지로 리다이렉트합니다.</p>
 *
 * @since Phase 3
 */
@Slf4j
@Component
public class ReauthenticationAccessDeniedHandler implements AccessDeniedHandler {

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
        AccessDeniedException accessDeniedException) throws IOException, ServletException {

        HttpSession session = request.getSession(false);

        // 재인증이 필요한 경우
        if (session != null && Boolean.TRUE.equals(session.getAttribute("REAUTH_REQUIRED"))) {
            String tenantId = (String) session.getAttribute("tenantId");
            String userId = (String) session.getAttribute("userId");

            log.info("Redirecting to /reauth due to HIGH security level: tenant={}, userId={}",
                tenantId, userId);

            // 원래 요청 URL 저장 (재인증 후 복귀용)
            String originalUrl = request.getRequestURI();
            if (request.getQueryString() != null) {
                originalUrl += "?" + request.getQueryString();
            }
            session.setAttribute("REAUTH_ORIGINAL_URL", originalUrl);

            // 필요한 인증 수단 가져오기
            @SuppressWarnings("unchecked")
            List<String> methods = (List<String>) session.getAttribute("REAUTH_METHODS");
            String methodsParam = methods != null && !methods.isEmpty()
                ? String.join(",", methods)
                : "email,totp";

            response.sendRedirect("/reauth?methods=" + methodsParam);
            return;
        }

        // 일반적인 Access Denied - 403 에러 페이지 또는 메시지
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("text/html; charset=UTF-8");
        response.getWriter().write(
            "<h1>접근 거부</h1>" +
            "<p>요청이 세션 정책에 의해 차단되었습니다.</p>" +
            "<p>사유: " + accessDeniedException.getMessage() + "</p>" +
            "<a href=\"/\">홈으로 돌아가기</a>"
        );
    }
}

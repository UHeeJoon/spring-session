package multitenant.security.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.LinkedHashSet;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

public class TenantAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

  @Override
  public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
      Authentication authentication) throws IOException, ServletException {
    HttpSession session = request.getSession(true);
    Object principal = authentication.getPrincipal();
    System.out.println(principal);
    if (principal instanceof TenantUserDetails details) {
      System.out.println(details);
      session.setAttribute("tenantId", details.getTenantId());
      session.setAttribute("userId", details.getUsername());
      session.setAttribute("groupIds", new LinkedHashSet<>(details.getGroups()));
      session.setAttribute("countryCode", details.getCountryCode());
      session.setAttribute("clientIp", request.getRemoteAddr());
    }
    // 보안 컨텍스트를 명시적으로 세션에 저장하여 이후 요청에서 인증이 로드되도록 보장
    SecurityContext context = SecurityContextHolder.getContext();
    context.setAuthentication(authentication);
    // 세션에 직접 컨텍스트를 기록하여 이후 요청에서 확실히 로드되도록 이중 보강
    session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
    new HttpSessionSecurityContextRepository().saveContext(context, request, response);
    response.sendRedirect("/");
  }
}

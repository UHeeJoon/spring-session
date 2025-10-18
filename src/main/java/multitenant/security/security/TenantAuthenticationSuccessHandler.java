package multitenant.security.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.LinkedHashSet;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.common.TrustedIpAddressResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

/**
 * 테넌트 인식 인증 성공 핸들러.
 *
 * <p>세션 고정 공격(Session Fixation Attack)을 방지하기 위해
 * 기존 세션을 완전히 무효화하고 새로운 세션을 생성합니다.</p>
 *
 * <h3>보안 메커니즘</h3>
 * <ul>
 *   <li>기존 세션 무효화: 인증 전 세션에 악의적 속성이 있을 수 있음</li>
 *   <li>새 세션 생성: 완전히 깨끗한 세션으로 시작</li>
 *   <li>검증된 속성만 설정: 인증된 사용자 정보만 세션에 저장</li>
 *   <li>IP 주소 기록: 세션 하이재킹 감지용</li>
 * </ul>
 *
 * @since Phase 2
 */
@Slf4j
@RequiredArgsConstructor
public class TenantAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

  private final TrustedIpAddressResolver trustedIpAddressResolver;
  private final multitenant.security.common.LoginAttemptService loginAttemptService;
  private final multitenant.security.common.IpChangeValidator ipChangeValidator;

  @Override
  public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
      Authentication authentication) throws IOException, ServletException {

    // 1. 기존 세션 무효화 (세션 고정 공격 방어)
    HttpSession oldSession = request.getSession(false);
    if (oldSession != null) {
      String oldSessionId = oldSession.getId();
      log.debug("Invalidating old session: {}", oldSessionId);
      oldSession.invalidate();
    }

    // 2. 완전히 새로운 세션 생성
    HttpSession newSession = request.getSession(true);
    log.debug("Created new session: {}", newSession.getId());

    // 3. 검증된 정보만 세션에 설정
    Object principal = authentication.getPrincipal();
    if (principal instanceof TenantUserDetails details) {
      // 클라이언트 IP 주소
      String clientIp = trustedIpAddressResolver.resolve(request);

      // 로그인 성공 기록 (브루트포스 방어 카운터 초기화)
      loginAttemptService.loginSucceeded(details.getUsername(), clientIp);

      // 테넌트 정보
      newSession.setAttribute("tenantId", details.getTenantId());
      newSession.setAttribute("userId", details.getUsername());
      newSession.setAttribute("groupIds", new LinkedHashSet<>(details.getGroups()));
      newSession.setAttribute("countryCode", details.getCountryCode());
      newSession.setAttribute("clientIp", clientIp);

      // IP 변경 감지를 위한 로그인 시점 기록
      ipChangeValidator.markLoginTime(newSession);

      log.info("User authenticated: tenant={}, userId={}, ip={}",
          details.getTenantId(), details.getUsername(), clientIp);
    }

    // 4. 보안 컨텍스트를 명시적으로 세션에 저장
    SecurityContext context = SecurityContextHolder.getContext();
    context.setAuthentication(authentication);
    newSession.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);
    new HttpSessionSecurityContextRepository().saveContext(context, request, response);

    // 5. 홈 페이지로 리다이렉트
    response.sendRedirect("/");
  }
}

package multitenant.security.policy.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import multitenant.security.common.TenantAware;
import multitenant.security.common.TrustedIpAddressResolver;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.application.SessionPolicyService;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.SessionLimitSettings;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.service.SecurityLevelService;
import multitenant.security.session.AtomicSessionLimiter;
import multitenant.security.session.JdbcSessionLimiter;
import multitenant.security.session.PrincipalRegistry;
import multitenant.security.session.ResilientSessionRepository;  // For instanceof check
import multitenant.security.session.SessionLimitSupport;
import org.springframework.http.HttpMethod;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Component
@RequiredArgsConstructor
public class SessionPolicyFilter extends OncePerRequestFilter {

  public static final String SESSION_POLICY_ID_ATTR = "sessionPolicy:lastAppliedId";
  public static final String SESSION_POLICY_EFFECT_ATTR = "sessionPolicy:lastEffect";
  public static final String SESSION_SECURITY_LEVEL_ATTR = "sessionSecurity:level";
  public static final String SESSION_SECURITY_REAUTH_METHODS_ATTR = "sessionSecurity:reauthMethods";

  private final SessionPolicyService sessionPolicyService;
  private final SecurityLevelService securityLevelService;
  private final PrincipalRegistry principalRegistry;
  private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;
  private final TrustedIpAddressResolver trustedIpAddressResolver;
  private final AtomicSessionLimiter atomicSessionLimiter;
  private final JdbcSessionLimiter jdbcSessionLimiter; // Phase 3: JDBC fallback limiter
  private final multitenant.security.common.IpChangeValidator ipChangeValidator;
  private final Clock clock;
  private static final String LAST_ROTATION_ATTR = "session:rotation:lastAt";

  /**
   * Phase 3: Circuit Breaker 상태 확인을 위한 ResilientSessionRepository 참조
   * sessionRepository를 ResilientSessionRepository로 캐스팅하여 사용
   */
  private ResilientSessionRepository getResilientSessionRepository() {
    if (sessionRepository instanceof ResilientSessionRepository resilient) {
      return resilient;
    }
    throw new IllegalStateException("sessionRepository is not a ResilientSessionRepository");
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
      FilterChain filterChain) throws ServletException, IOException {
    HttpSession session = request.getSession(false);
    if (session != null) {
      try {
        PolicyEvaluationContext context = buildContext(request, session);
        PolicyEvaluationResult result = sessionPolicyService.evaluate(context);
        session.setAttribute(SESSION_POLICY_ID_ATTR, result.policyId());
        session.setAttribute(SESSION_POLICY_EFFECT_ATTR, result.effect());
        applySecurityLevel(session, context);
        applySessionLimits(session, context, result);
        if (!result.allowed()) {
          throw new AccessDeniedException("Access blocked by session policy");
        }
      } catch (AccessDeniedException e) {
        // 재인증 필요한 경우 /reauth로 리다이렉트
        if (Boolean.TRUE.equals(session.getAttribute("REAUTH_REQUIRED"))) {
          handleReauthRequired(request, response, session);
          return;
        }
        // 일반적인 접근 거부는 403 응답
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("text/html; charset=UTF-8");
        response.getWriter().write(
            "<h1>접근 거부</h1>" +
            "<p>요청이 세션 정책에 의해 차단되었습니다.</p>" +
            "<p>사유: " + e.getMessage() + "</p>" +
            "<a href=\"/\">홈으로 돌아가기</a>"
        );
        return;
      }
    }
    filterChain.doFilter(request, response);
  }

  /**
   * 재인증이 필요한 경우 /reauth로 리다이렉트합니다.
   */
  private void handleReauthRequired(HttpServletRequest request, HttpServletResponse response,
      HttpSession session) throws IOException {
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
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    String path = request.getServletPath();
    if (HttpMethod.OPTIONS.matches(request.getMethod())) {
      return true;
    }
    return path.startsWith("/login") || path.startsWith("/reauth") || path.startsWith("/actuator")
        || path.startsWith("/error") || path.startsWith("/css/") || path.startsWith("/js/")
        || path.startsWith("/images/") || path.startsWith("/webjars/") || path.startsWith("/favicon")
        || path.startsWith("/assets/");
  }

  private PolicyEvaluationContext buildContext(HttpServletRequest request, HttpSession session) {
    String tenantId = firstNonBlank(
        attributeAsString(session.getAttribute("tenantId")),
        resolveTenantFromPrincipal());
    String userId = firstNonBlank(
        attributeAsString(session.getAttribute("userId")),
        resolveUserFromPrincipal());
    // 세션에 저장된 그룹만 신뢰 (인증 시점에 설정된 값)
    Set<String> groupIds = resolveGroupsFromSession(session.getAttribute("groupIds"));

    // IP 주소: 매 요청마다 재검증 (세션 하이재킹 감지)
    String currentIp = resolveClientIp(request);
    String sessionIp = attributeAsString(session.getAttribute("clientIp"));
    detectIpChange(session, tenantId, userId, sessionIp, currentIp);
    // 최신 IP로 세션 업데이트
    session.setAttribute("clientIp", currentIp);

    String country = firstNonBlank(
        attributeAsString(session.getAttribute("countryCode")),
        request.getHeader("X-Location-Country"));
    if (country != null) {
      country = country.trim().toUpperCase(Locale.ROOT);
    }
    return new PolicyEvaluationContext(tenantId, userId, groupIds, currentIp, country,
        ZonedDateTime.now());
  }

  /**
   * IP 주소 변경을 감지하고 보안 이벤트를 기록합니다.
   *
   * <p>세션 하이재킹이나 VPN 변경을 감지하기 위해 매 요청마다 IP를 검증합니다.
   * IP 변경 감지 시 다음 조치를 수행합니다:</p>
   * <ul>
   *   <li>SUSPICIOUS_IP 보안 이벤트 기록</li>
   *   <li>경고 로그 출력</li>
   *   <li>설정에 따라 세션 무효화 또는 재인증 요구</li>
   * </ul>
   *
   * @param session 현재 세션
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @param sessionIp 세션에 저장된 IP
   * @param currentIp 현재 요청의 IP
   * @throws AccessDeniedException IP 변경이 차단된 경우
   */
  private void detectIpChange(HttpSession session, String tenantId, String userId,
      String sessionIp, String currentIp) {
    if (tenantId == null || tenantId.isBlank() || userId == null || userId.isBlank()) {
      return;
    }

    // IP 변경 검증 (IpChangeValidator가 설정에 따라 처리)
    boolean ipChanged = ipChangeValidator.validateIpChange(
        session, sessionIp, currentIp, tenantId, userId);

    // IP가 변경되었고 보안 이벤트 기록이 필요한 경우
    if (ipChanged) {
      try {
        // Phase 3 개선: 중요 이벤트는 registerCriticalEvent 사용 (즉시 캐시 무효화)
        SecurityLevel updatedLevel = securityLevelService.registerCriticalEvent(
            tenantId,
            userId,
            "SUSPICIOUS_IP",
            "IP changed from " + sessionIp + " to " + currentIp
        );

        log.warn("Security level updated due to IP change: tenant={}, userId={}, level={}",
            tenantId, userId, updatedLevel);

        // 재인증 요구 (설정에 따라)
        if (securityProperties().ipChangeDetection().requireReauthOnChange()) {
          session.setAttribute("REAUTH_REQUIRED", true);
          session.setAttribute("REAUTH_REASON", "IP address changed");

          // 보안 레벨이 HIGH인 경우 즉시 재인증 메서드 설정
          if (updatedLevel == SecurityLevel.HIGH) {
            session.setAttribute("REAUTH_METHODS", List.of("email", "webauthn", "totp"));
          }
        }
      } catch (Exception e) {
        log.error("Failed to handle IP change event", e);
      }
    }
  }

  private multitenant.security.config.SecurityProperties securityProperties() {
    return ipChangeValidator.securityProperties;
  }

  /**
   * 보안 레벨을 확인하고 필요시 재인증을 요구합니다.
   *
   * <p>보안 레벨이 HIGH인 경우:</p>
   * <ul>
   *   <li>재인증 완료 플래그 확인 (최근 5분 이내)</li>
   *   <li>플래그 없으면 재인증 필요 플래그 설정</li>
   *   <li>AccessDeniedException을 던져 AuthenticationEntryPoint로 제어 이동</li>
   * </ul>
   *
   * @param session 현재 세션
   * @param context 정책 평가 컨텍스트
   */
  private void applySecurityLevel(HttpSession session, PolicyEvaluationContext context) {
    if (context.tenantId() == null || context.tenantId().isBlank()
        || context.userId() == null || context.userId().isBlank()) {
      session.setAttribute(SESSION_SECURITY_LEVEL_ATTR, SecurityLevel.LOW);
      return;
    }

    SecurityLevel level = securityLevelService.resolveSecurityLevel(context.tenantId(),
        context.userId());
    session.setAttribute(SESSION_SECURITY_LEVEL_ATTR, level);
    List<String> reauthMethods = resolveReauthMethods(level);
    session.setAttribute(SESSION_SECURITY_REAUTH_METHODS_ATTR, reauthMethods);

    if (level == SecurityLevel.HIGH) {
      // 재인증 완료 확인 (최근 5분 이내)
      Long reauthCompletedAt = (Long) session.getAttribute("REAUTH_COMPLETED_AT");
      if (reauthCompletedAt != null) {
        long timeSinceReauth = clock.millis() - reauthCompletedAt;
        if (timeSinceReauth < 300_000) { // 5분
          log.debug("재인증 완료 후 유예 기간 내: {}ms 전", timeSinceReauth);
          return;
        } else {
          // 유예 기간 만료
          session.removeAttribute("REAUTH_COMPLETED_AT");
        }
      }

      // 재인증 필요
      session.setAttribute("REAUTH_REQUIRED", true);
      session.setAttribute("REAUTH_METHODS", reauthMethods);

      log.warn("HIGH 보안 레벨 감지, 재인증 필요: tenant={}, userId={}, methods={}",
          context.tenantId(), context.userId(), reauthMethods);

      throw new AccessDeniedException("Reauthentication required: " + String.join(", ", reauthMethods));
    }
  }

  private List<String> resolveReauthMethods(SecurityLevel level) {
    return switch (level) {
      case LOW -> List.of();
      case MEDIUM -> List.of("email", "totp");
      case HIGH -> List.of("email", "webauthn", "totp");
    };
  }

  /**
   * 세션 제한 정책을 적용합니다.
   *
   * <p>다음 제한 사항을 확인하고 적용합니다:</p>
   * <ul>
   *   <li>최대 유휴 시간 (Max Idle Timeout)</li>
   *   <li>최대 세션 수명 (Max Lifetime)</li>
   *   <li>동시 세션 수 제한 (Max Sessions) - AtomicSessionLimiter 사용</li>
   * </ul>
   *
   * @param session 현재 세션
   * @param context 정책 평가 컨텍스트
   * @param result 정책 평가 결과
   */
  private void applySessionLimits(HttpSession session, PolicyEvaluationContext context,
      PolicyEvaluationResult result) {
    if (context.tenantId() == null || context.tenantId().isBlank()) {
      return;
    }
    String tenantId = context.tenantId().trim();
    String userId = context.userId();
    if (!StringUtils.hasText(userId)) {
      return;
    }
    String userKey = (tenantId + ":" + userId.trim()).toLowerCase(Locale.ROOT);
    principalRegistry.register(tenantId, userKey);
    session.setAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, userKey);

    SessionLimitSettings settings = result.sessionLimits();
    if (settings == null) {
      settings = new SessionLimitSettings(0, Duration.ZERO, Duration.ZERO);
    }

    // 1. 최대 유휴 시간 적용
    if (settings.maxIdle().isZero()) {
      session.setMaxInactiveInterval(-1);
    } else if (settings.hasIdleLimit()) {
      long idleSeconds = Math.min(Integer.MAX_VALUE, Math.max(1, settings.maxIdle().getSeconds()));
      session.setMaxInactiveInterval((int) idleSeconds);
    }

    // 2. 최대 세션 수명 확인
    if (settings.hasDurationLimit()) {
      Instant created = Instant.ofEpochMilli(session.getCreationTime());
      Instant expiration = created.plus(settings.maxDuration());
      if (clock.instant().isAfter(expiration)) {
        session.invalidate();
        throw new AccessDeniedException("Session exceeded maximum lifetime");
      }
    }

    // 3. 동시 세션 수 제한 (Phase 3: Redis 또는 JDBC limiter 사용)
    if (!settings.hasMaxSessionsLimit()) {
      return;
    }

    // 새 세션이거나 세션 ID 로테이션 직후에는 검증 생략 (유예 기간)
    if (session.isNew()) {
      return;
    }
    Long lastRotatedAt = (Long) session.getAttribute(LAST_ROTATION_ATTR);
    if (lastRotatedAt != null && (clock.millis() - lastRotatedAt) < 1500) {
      return;
    }

    // Phase 3 개선: Circuit Breaker 상태에 따라 Redis 또는 JDBC limiter 사용
    io.github.resilience4j.circuitbreaker.CircuitBreaker.State cbState =
        getResilientSessionRepository().getCircuitBreakerState();

    AtomicSessionLimiter.SessionLimitResult limitResult;

    if (cbState == io.github.resilience4j.circuitbreaker.CircuitBreaker.State.OPEN
        || cbState == io.github.resilience4j.circuitbreaker.CircuitBreaker.State.FORCED_OPEN) {

      // Circuit Breaker OPEN: JDBC limiter 사용
      log.debug("Using JDBC session limiter (Circuit Breaker: {})", cbState);
      limitResult = jdbcSessionLimiter.enforceLimit(
          userKey,
          session.getId(),
          settings.maxSessions()
      );

    } else {

      // Circuit Breaker CLOSED/HALF_OPEN: Redis Lua 스크립트 사용
      log.trace("Using Redis session limiter (Circuit Breaker: {})", cbState);
      String indexKey = "spring:session:index:"
          + SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE + ":" + userKey;
      limitResult = atomicSessionLimiter.enforceLimit(
          indexKey,
          session.getId(),
          settings.maxSessions()
      );
    }

    if (!limitResult.isAllowed()) {
      session.invalidate();
      throw new AccessDeniedException("Maximum session count exceeded");
    }

    if (limitResult.getRemovedCount() > 0) {
      log.info("Removed {} old sessions for user: tenant={}, userId={}, limiter={}",
          limitResult.getRemovedCount(), tenantId, userId,
          (cbState == io.github.resilience4j.circuitbreaker.CircuitBreaker.State.OPEN
              || cbState == io.github.resilience4j.circuitbreaker.CircuitBreaker.State.FORCED_OPEN)
              ? "JDBC" : "Redis");
    }
  }

  // rotation handled at response-commit filter

  private String resolveClientIp(HttpServletRequest request) {
    return trustedIpAddressResolver.resolve(request);
  }

  /**
   * 세션에서 그룹 ID를 안전하게 추출합니다.
   *
   * <p>보안상의 이유로 HTTP 헤더를 통한 그룹 정보는 신뢰하지 않으며,
   * 오직 세션에 저장된 값만 사용합니다. 세션 값은 인증 시점에
   * {@link multitenant.security.security.TenantAuthenticationSuccessHandler}에서 설정됩니다.</p>
   *
   * @param attribute 세션에 저장된 그룹 정보 (Collection 또는 String)
   * @return 그룹 ID 집합
   */
  private Set<String> resolveGroupsFromSession(Object attribute) {
    Set<String> groups = new LinkedHashSet<>();
    if (attribute instanceof Collection<?> collection) {
      for (Object value : collection) {
        String text = attributeAsString(value);
        if (text != null && !text.isBlank()) {
          groups.add(text);
        }
      }
    } else {
      String text = attributeAsString(attribute);
      if (text != null && !text.isBlank()) {
        groups.add(text);
      }
    }
    return groups;
  }

  private String attributeAsString(Object value) {
    return value == null ? null : value.toString();
  }

  private String firstNonBlank(String... values) {
    for (String value : values) {
      if (value != null && !value.isBlank()) {
        return value;
      }
    }
    return null;
  }

  private String resolveUserFromPrincipal() {
    var authentication = org.springframework.security.core.context.SecurityContextHolder.getContext()
        .getAuthentication();
    if (authentication == null) {
      return null;
    }
    Object principal = authentication.getPrincipal();
    if (principal instanceof org.springframework.security.core.userdetails.UserDetails details) {
      return details.getUsername();
    }
    return authentication.getName();
  }

  private String resolveTenantFromPrincipal() {
    var authentication = org.springframework.security.core.context.SecurityContextHolder.getContext()
        .getAuthentication();
    if (authentication == null) {
      return null;
    }
    Object principal = authentication.getPrincipal();
    if (principal instanceof TenantAware tenantAware) {
      return tenantAware.getTenantId();
    }
    return null;
  }
}

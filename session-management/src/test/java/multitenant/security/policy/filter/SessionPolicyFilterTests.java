package multitenant.security.policy.filter;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import multitenant.security.common.TrustedIpAddressResolver;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.application.SessionPolicyService;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.SessionLimitSettings;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.service.SecurityLevelService;
import multitenant.security.session.PrincipalRegistry;
import multitenant.security.session.SessionLimitSupport;
import multitenant.security.session.SessionPrincipalRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.MapSession;
import org.springframework.session.Session;

class SessionPolicyFilterTests {

  private SessionPolicyService sessionPolicyService;
  private SecurityLevelService securityLevelService;
  private FindByIndexNameSessionRepository<? extends Session> sessionRepository;
  private PrincipalRegistry principalRegistry;
  private TrustedIpAddressResolver trustedIpAddressResolver;
  private Clock clock;
  private SessionPolicyFilter filter;

  @BeforeEach
  void setUp() {
    sessionPolicyService = Mockito.mock(SessionPolicyService.class);
    securityLevelService = Mockito.mock(SecurityLevelService.class);
    sessionRepository = Mockito.mock(FindByIndexNameSessionRepository.class);
    principalRegistry = new SessionPrincipalRegistry();
    trustedIpAddressResolver = new TrustedIpAddressResolver(List.of("127.0.0.1/32"));
    clock = Clock.fixed(Instant.parse("2025-01-01T00:00:00Z"), ZoneOffset.UTC);
    filter = new SessionPolicyFilter(sessionPolicyService, securityLevelService,
        principalRegistry, sessionRepository, trustedIpAddressResolver, clock);

    given(sessionPolicyService.evaluate(any(PolicyEvaluationContext.class)))
        .willReturn(PolicyEvaluationResult.allowDefault(new SessionLimitSettings(0,
            Duration.ofMinutes(30), Duration.ZERO)));
    given(securityLevelService.resolveSecurityLevel(anyString(), anyString()))
        .willReturn(SecurityLevel.LOW);
  }

  @Test
  void appliesIdleTimeoutFromTenantSettings() throws Exception {
    SessionLimitSettings settings = new SessionLimitSettings(0, Duration.ofMinutes(5), Duration.ZERO);
    given(sessionPolicyService.evaluate(any(PolicyEvaluationContext.class)))
        .willReturn(PolicyEvaluationResult.allow(null, null, settings));
    given(sessionRepository.findByIndexNameAndIndexValue(anyString(), anyString()))
        .willReturn(Map.of());

    MockHttpSession session = new MockHttpSession();
    session.setAttribute("tenantId", "tenant1");
    session.setAttribute("userId", "alice");

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setSession(session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    FilterChain chain = new MockFilterChain();

    filter.doFilter(request, response, chain);

    assertThat(session.getMaxInactiveInterval()).isEqualTo(300);
    verify(sessionRepository, never()).findByIndexNameAndIndexValue(anyString(), anyString());
  }

  @Test
  void exceedsAbsoluteDurationInvalidatesSession() {
    SessionLimitSettings settings = new SessionLimitSettings(0, Duration.ofMinutes(30),
        Duration.ofMinutes(10));
    given(sessionPolicyService.evaluate(any(PolicyEvaluationContext.class)))
        .willReturn(PolicyEvaluationResult.allow(null, null, settings));
    given(sessionRepository.findByIndexNameAndIndexValue(anyString(), anyString()))
        .willReturn(Map.of());

    MockHttpSession session = new MutableCreationTimeSession(
        Instant.parse("2024-12-31T23:30:00Z").toEpochMilli());
    session.setAttribute("tenantId", "tenant1");
    session.setAttribute("userId", "alice");

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setSession(session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    assertThatThrownBy(() -> filter.doFilter(request, response, new MockFilterChain()))
        .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
  }

  @Test
  void zeroIdleTimeoutDisablesExpiration() throws Exception {
    SessionLimitSettings settings = new SessionLimitSettings(0, Duration.ZERO, Duration.ZERO);
    given(sessionPolicyService.evaluate(any(PolicyEvaluationContext.class)))
        .willReturn(PolicyEvaluationResult.allow(null, null, settings));
    given(sessionRepository.findByIndexNameAndIndexValue(anyString(), anyString()))
        .willReturn(Map.of());

    MockHttpSession session = new MockHttpSession();
    session.setAttribute("tenantId", "tenant1");
    session.setAttribute("userId", "alice");

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setSession(session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, new MockFilterChain());

    assertThat(session.getMaxInactiveInterval()).isEqualTo(-1);
  }

  @Test
  void enforcesMaxSessionsByRemovingOldOnes() throws Exception {
    SessionLimitSettings settings = new SessionLimitSettings(1, Duration.ofMinutes(30),
        Duration.ZERO);
    given(sessionPolicyService.evaluate(any(PolicyEvaluationContext.class)))
        .willReturn(PolicyEvaluationResult.allow(null, null, settings));

    MapSession olderSession = new MapSession("old-1");
    olderSession.setLastAccessedTime(clock.instant().minusSeconds(600));
    MapSession newerSession = new MapSession("old-2");
    newerSession.setLastAccessedTime(clock.instant().minusSeconds(60));

    Map<String, Session> existingSessions = Map.of(
        olderSession.getId(), olderSession,
        newerSession.getId(), newerSession
    );
    given(sessionRepository.findByIndexNameAndIndexValue(
        SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, "tenant1:alice"))
        .willAnswer(invocation -> existingSessions);

    MockHttpSession session = new MockHttpSession();
    session.setAttribute("tenantId", "tenant1");
    session.setAttribute("userId", "alice");

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setSession(session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, new MockFilterChain());

    assertThat(session.getAttribute(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE))
        .isEqualTo("tenant1:alice");
    assertThat(principalRegistry.principalsForTenant("tenant1"))
        .contains("tenant1:alice");
    verify(sessionRepository).deleteById("old-1");
    verify(sessionRepository).deleteById("old-2");
    verify(sessionRepository, never()).deleteById(session.getId());
  }

  @Test
  void storesReauthMethodsForHighSecurityLevel() {
    given(securityLevelService.resolveSecurityLevel(anyString(), anyString()))
        .willReturn(SecurityLevel.HIGH);

    MockHttpSession session = new MockHttpSession();
    session.setAttribute("tenantId", "tenant1");
    session.setAttribute("userId", "alice");

    MockHttpServletRequest request = new MockHttpServletRequest();
    request.setSession(session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    assertThatThrownBy(() -> filter.doFilter(request, response, new MockFilterChain()))
        .isInstanceOf(org.springframework.security.access.AccessDeniedException.class)
        .hasMessageContaining("Reauthentication required");

    Object methods = session.getAttribute(SessionPolicyFilter.SESSION_SECURITY_REAUTH_METHODS_ATTR);
    assertThat(methods).isInstanceOf(List.class);
    @SuppressWarnings("unchecked")
    List<String> reauthMethods = (List<String>) methods;
    assertThat(reauthMethods).containsExactlyInAnyOrder("email", "webauthn", "totp");
  }

  private static class MutableCreationTimeSession extends MockHttpSession {

    private final long creationTime;

    private MutableCreationTimeSession(long creationTime) {
      this.creationTime = creationTime;
    }

    @Override
    public long getCreationTime() {
      return creationTime;
    }
  }
}

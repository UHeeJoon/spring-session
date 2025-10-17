package multitenant.security.policy.web;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

import java.time.Duration;
import java.time.Instant;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import multitenant.security.config.TimeConfig;
import multitenant.security.policy.application.admin.PolicyAdminService;
import multitenant.security.policy.application.admin.PolicySummary;
import multitenant.security.policy.application.admin.PolicySummary.PolicySummaryRule;
import multitenant.security.policy.application.PolicyEvaluationResult;
import multitenant.security.policy.application.SessionPolicyService;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.SessionPolicyScope;
import multitenant.security.policy.domain.SessionLimitSettings;
import multitenant.security.policy.web.dto.PolicyCreationForm;
import multitenant.security.policy.web.dto.PolicyTestForm;
import multitenant.security.policy.web.dto.SecurityLevelActionForm;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.SecurityLevelState;
import multitenant.security.securitylevel.service.SecurityLevelService;
import multitenant.security.session.SessionInvalidationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = PolicyAdminController.class)
@Import(TimeConfig.class)
@WithMockUser
class PolicyAdminControllerTests {

  @Autowired
  private MockMvc mockMvc;

  @MockitoBean
  private PolicyAdminService policyAdminService;

  @MockitoBean
  private SecurityLevelService securityLevelService;

  @MockitoBean
  private SessionPolicyService sessionPolicyService;

  @MockitoBean
  private SessionInvalidationService sessionInvalidationService;

  @MockitoBean
  @SuppressWarnings("unchecked")
  private FindByIndexNameSessionRepository<Session> sessionRepository;

  @MockitoBean
  private Clock clock;

  private List<PolicySummary> samplePolicies;

  @BeforeEach
  void setUp() {
    PolicySummaryRule rule = new PolicySummaryRule(1L, 1, "TIME_WINDOW",
        "{\"start\":\"09:00\",\"end\":\"18:00\"}", "ALLOW", PolicyStatus.ACTIVE,
        3, 30, null);
    samplePolicies = List.of(
        new PolicySummary(1L, "allow business", 100, PolicyStatus.ACTIVE, false,
            List.of("tenant1"), List.of(), List.of("engineering"), List.of(), List.of(), List.of(),
            List.of(rule))
    );

    given(policyAdminService.findAllPolicies()).willReturn(samplePolicies);
    given(securityLevelService.currentLevel(any(), any()))
        .willReturn(new SecurityLevelState(SecurityLevel.LOW, Instant.now(), 0));
    given(securityLevelService.recentActions(any(), any())).willReturn(List.of());
    SessionPolicy samplePolicy = samplePolicy();
    given(policyAdminService.createPolicy(any(PolicyCreationForm.class)))
        .willReturn(samplePolicy);
    given(policyAdminService.getPolicy(anyLong())).willReturn(samplePolicy);
    given(policyAdminService.toggleRule(anyLong(), anyLong())).willReturn(samplePolicy);
    given(sessionPolicyService.evaluate(any())).willReturn(PolicyEvaluationResult.allowDefault(
        new SessionLimitSettings(0, Duration.ZERO, Duration.ZERO)));
    given(sessionInvalidationService.expireTenantSessions(any()))
        .willReturn(Set.of());
    given(sessionInvalidationService.expireTenantGroupSessions(any(), any()))
        .willReturn(Set.of());
    given(sessionInvalidationService.expireTenantUserSessions(any(), any()))
        .willReturn(Set.of());
  }

  @Test
  void viewPoliciesShowsExistingData() throws Exception {
    mockMvc.perform(get("/admin/policies"))
        .andExpect(status().isOk())
        .andExpect(view().name("admin/policies"))
        .andExpect(model().attributeExists("policies"))
        .andExpect(model().attributeExists("policyForm"))
        .andExpect(model().attributeExists("testForm"));
  }

  @Test
  void createPolicyRedirectsWithSuccess() throws Exception {
    mockMvc.perform(post("/admin/policies")
            .param("name", "test policy")
            .param("tenantId", "tenant1")
            .param("conditionType", "TIME_WINDOW")
            .param("effect", "ALLOW")
            .param("timeStart", "09:00")
            .param("timeEnd", "18:00")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"))
        .andExpect(flash().attribute("successMessage", containsString("생성")));

    verify(policyAdminService).createPolicy(any(PolicyCreationForm.class));
  }

  @Test
  void registerSecurityEventUsesService() throws Exception {
    mockMvc.perform(post("/admin/policies/security-level/events")
            .param("tenantId", "tenantX")
            .param("userId", "userY")
            .param("actionType", "LOGIN_FAILURE")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"));

    verify(securityLevelService).registerAction(eq("tenantX"), eq("userY"), eq("LOGIN_FAILURE"),
        org.mockito.ArgumentMatchers.isNull());
  }

  @Test
  void expireTenantSessionsInvokesService() throws Exception {
    mockMvc.perform(post("/admin/policies/sessions/expire/tenant")
            .param("tenantId", "tenant1")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"));

    verify(sessionInvalidationService).expireTenantSessions("tenant1");
  }

  @Test
  void expireTenantGroupSessionsInvokesService() throws Exception {
    mockMvc.perform(post("/admin/policies/sessions/expire/group")
            .param("tenantId", "tenant1")
            .param("groupId", "engineering")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"));

    verify(sessionInvalidationService).expireTenantGroupSessions("tenant1", "engineering");
  }

  @Test
  void expireTenantUserSessionsInvokesService() throws Exception {
    mockMvc.perform(post("/admin/policies/sessions/expire/user")
            .param("tenantId", "tenant1")
            .param("userId", "alice")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"));

    verify(sessionInvalidationService).expireTenantUserSessions("tenant1", "alice");
  }

  @Test
  void editPolicyShowsForm() throws Exception {
    mockMvc.perform(get("/admin/policies/42/edit"))
        .andExpect(status().isOk())
        .andExpect(view().name("admin/policies"))
        .andExpect(model().attributeExists("policyForm"))
        .andExpect(model().attribute("editingPolicyId", 42L));
  }

  @Test
  void toggleRuleInvokesService() throws Exception {
    mockMvc.perform(post("/admin/policies/1/rules/10/toggle")
            .with(SecurityMockMvcRequestPostProcessors.csrf()))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/admin/policies"));

    verify(policyAdminService).toggleRule(1L, 10L);
  }

  private SessionPolicy samplePolicy() {
    Instant now = Instant.parse("2025-01-01T00:00:00Z");
    SessionPolicy policy = SessionPolicy.create(
        "tenant1 policy",
        null,
        100,
        PolicyStatus.ACTIVE,
        false,
        now,
        0L);
    SessionPolicyScope tenant = SessionPolicyScope.policyScope(null, PolicyScopeType.TENANT,
        "tenant1", false, now, 0L);
    SessionPolicyScope group = SessionPolicyScope.policyScope(null, PolicyScopeType.GROUP,
        "engineering", false, now, 0L);
    policy.replaceAssignments(List.of(tenant, group));

    String conditionJson = "{\"start\":\"09:00\",\"end\":\"18:00\",\"zone\":\"Asia/Seoul\"}";
    SessionPolicyRule rule = SessionPolicyRule.create(policy, "rule1", 1, PolicyStatus.ACTIVE,
        PolicyConditionType.TIME_WINDOW, conditionJson, PolicyEffect.ALLOW, now, 0L);
    rule.applySessionLimits(3, 30, 480);
    policy.replaceRules(List.of(rule));
    return policy;
  }
}

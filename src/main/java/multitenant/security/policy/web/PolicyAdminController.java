package multitenant.security.policy.web;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import multitenant.security.policy.application.admin.PolicyAdminService;
import multitenant.security.policy.application.admin.PolicyTestOutcome;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.PolicyScopeRole;
import multitenant.security.policy.domain.PolicyScopeType;
import multitenant.security.policy.domain.PolicyStatus;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.domain.SessionPolicyRule;
import multitenant.security.policy.domain.SessionPolicyScope;
import multitenant.security.policy.filter.SessionPolicyFilter;
import multitenant.security.policy.web.dto.PolicyCreationForm;
import multitenant.security.policy.web.dto.PolicyTestForm;
import multitenant.security.policy.web.dto.SecurityLevelActionForm;
import multitenant.security.policy.web.dto.SessionExpirationForm;
import multitenant.security.securitylevel.SecurityLevelState;
import multitenant.security.securitylevel.service.SecurityLevelService;
import multitenant.security.session.SessionInvalidationService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/admin/policies")
public class PolicyAdminController {

  private final PolicyAdminService policyAdminService;
  private final SecurityLevelService securityLevelService;
  private final SessionInvalidationService sessionInvalidationService;
  private final ObjectMapper objectMapper;

  public PolicyAdminController(PolicyAdminService policyAdminService,
      SecurityLevelService securityLevelService,
      SessionInvalidationService sessionInvalidationService,
      ObjectMapper objectMapper) {
    this.policyAdminService = policyAdminService;
    this.securityLevelService = securityLevelService;
    this.sessionInvalidationService = sessionInvalidationService;
    this.objectMapper = objectMapper;
  }

  @GetMapping
  public String viewPolicies(Model model, HttpServletRequest request) {
    prepareBaseModel(model, request);
    return "admin/policies";
  }

  @PostMapping
  public String createPolicy(@ModelAttribute PolicyCreationForm policyForm,
      RedirectAttributes redirectAttributes) {
    try {
      policyAdminService.createPolicy(policyForm);
      redirectAttributes.addFlashAttribute("successMessage", "정책이 생성되었습니다.");
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
      redirectAttributes.addFlashAttribute("policyForm", policyForm);
    }
    return "redirect:/admin/policies";
  }

  @GetMapping("/{policyId}/edit")
  public String editPolicy(@PathVariable Long policyId, Model model, HttpServletRequest request) {
    SessionPolicy policy = policyAdminService.getPolicy(policyId);
    PolicyCreationForm form = mapPolicyToForm(policy);
    model.addAttribute("policyForm", form);
    model.addAttribute("editingPolicyId", policyId);
    prepareBaseModel(model, request);
    return "admin/policies";
  }

  @PostMapping("/{policyId}/update")
  public String updatePolicy(@PathVariable Long policyId,
      @ModelAttribute PolicyCreationForm policyForm,
      RedirectAttributes redirectAttributes) {
    try {
      policyAdminService.updatePolicy(policyId, policyForm);
      redirectAttributes.addFlashAttribute("successMessage", "정책이 수정되었습니다.");
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
      redirectAttributes.addFlashAttribute("policyForm", policyForm);
      redirectAttributes.addFlashAttribute("editingPolicyId", policyId);
    }
    return "redirect:/admin/policies";
  }

  @PostMapping("/{policyId}/toggle")
  public String togglePolicy(@PathVariable Long policyId, RedirectAttributes redirectAttributes) {
    try {
      policyAdminService.togglePolicy(policyId);
      redirectAttributes.addFlashAttribute("successMessage", "정책 활성 상태가 변경되었습니다.");
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
    }
    return "redirect:/admin/policies";
  }

  @PostMapping("/{policyId}/delete")
  public String deletePolicy(@PathVariable Long policyId, RedirectAttributes redirectAttributes) {
    try {
      policyAdminService.deletePolicy(policyId);
      redirectAttributes.addFlashAttribute("successMessage", "정책이 삭제되었습니다.");
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
    }
    return "redirect:/admin/policies";
  }

  @PostMapping("/evaluate")
  public String evaluatePolicy(@ModelAttribute PolicyTestForm testForm,
      RedirectAttributes redirectAttributes, HttpServletRequest request) {
    try {
      PolicyTestOutcome outcome = policyAdminService.evaluatePolicy(testForm);
      redirectAttributes.addFlashAttribute("testOutcome", outcome);
      redirectAttributes.addFlashAttribute("testForm", testForm);
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
      redirectAttributes.addFlashAttribute("testForm", testForm);
    }
    HttpSession session = request.getSession(false);
    if (session != null) {
      storeLastFormValues(testForm, session);
    }
    return "redirect:/admin/policies";
  }

  @PostMapping("/session")
  public String seedSessionContext(@ModelAttribute PolicyTestForm sessionForm,
      HttpServletRequest request, RedirectAttributes redirectAttributes) {
    HttpSession session = request.getSession(true);
    if (StringUtils.hasText(sessionForm.getTenantId())) {
      session.setAttribute("tenantId", sessionForm.getTenantId().trim());
    }
    if (StringUtils.hasText(sessionForm.getUserId())) {
      session.setAttribute("userId", sessionForm.getUserId().trim());
    }
    session.setAttribute("groupIds", Arrays.stream(
            StringUtils.hasText(sessionForm.getGroupIds()) ? sessionForm.getGroupIds().split(",|\n")
                : new String[0])
        .map(String::trim)
        .filter(StringUtils::hasText)
        .collect(Collectors.toCollection(LinkedHashSet::new)));
    if (StringUtils.hasText(sessionForm.getCountryCode())) {
      session.setAttribute("countryCode", sessionForm.getCountryCode().trim());
    }
    if (StringUtils.hasText(sessionForm.getClientIp())) {
      session.setAttribute("clientIp", sessionForm.getClientIp().trim());
    }
    redirectAttributes.addFlashAttribute("successMessage", "세션 컨텍스트가 갱신되었습니다.");
    redirectAttributes.addFlashAttribute("testForm", sessionForm);
    return "redirect:/admin/policies";
  }

  @PostMapping("/security-level/events")
  public String registerSecurityEvent(@ModelAttribute SecurityLevelActionForm actionForm,
      RedirectAttributes redirectAttributes) {
    try {
      securityLevelService.registerAction(actionForm.getTenantId(), actionForm.getUserId(),
          actionForm.getActionType(), actionForm.getDetail());
      redirectAttributes.addFlashAttribute("successMessage", "행동 이벤트가 기록되었습니다.");
    } catch (IllegalArgumentException ex) {
      redirectAttributes.addFlashAttribute("errorMessage", ex.getMessage());
    }
    redirectAttributes.addFlashAttribute("securityActionForm", actionForm);
    return "redirect:/admin/policies";
  }

  @PostMapping("/sessions/expire/tenant")
  public String expireTenantSessions(@ModelAttribute SessionExpirationForm form,
      RedirectAttributes redirectAttributes) {
    var removed = sessionInvalidationService.expireTenantSessions(form.getTenantId());
    redirectAttributes.addFlashAttribute("successMessage",
        removed.isEmpty()
            ? "해당 테넌트의 활성 세션이 없습니다."
            : String.format("%d개의 세션이 만료되었습니다.", removed.size()));
    redirectAttributes.addFlashAttribute("tenantSessionExpireForm", form);
    return "redirect:/admin/policies";
  }

  @PostMapping("/sessions/expire/group")
  public String expireTenantGroupSessions(@ModelAttribute SessionExpirationForm form,
      RedirectAttributes redirectAttributes) {
    var removed = sessionInvalidationService.expireTenantGroupSessions(
        form.getTenantId(), form.getGroupId());
    redirectAttributes.addFlashAttribute("successMessage",
        removed.isEmpty()
            ? "해당 조건과 일치하는 세션이 없습니다."
            : String.format("%d개의 세션이 만료되었습니다.", removed.size()));
    redirectAttributes.addFlashAttribute("tenantGroupExpireForm", form);
    return "redirect:/admin/policies";
  }

  @PostMapping("/sessions/expire/user")
  public String expireTenantUserSessions(@ModelAttribute SessionExpirationForm form,
      RedirectAttributes redirectAttributes) {
    var removed = sessionInvalidationService.expireTenantUserSessions(
        form.getTenantId(), form.getUserId());
    redirectAttributes.addFlashAttribute("successMessage",
        removed.isEmpty()
            ? "해당 사용자의 활성 세션이 없습니다."
            : String.format("%d개의 세션이 만료되었습니다.", removed.size()));
    redirectAttributes.addFlashAttribute("tenantUserExpireForm", form);
    return "redirect:/admin/policies";
  }

  private void prepareBaseModel(Model model, HttpServletRequest request) {
    if (!model.containsAttribute("policyForm")) {
      model.addAttribute("policyForm", new PolicyCreationForm());
    }
    if (!model.containsAttribute("editingPolicyId")) {
      model.addAttribute("editingPolicyId", null);
    }
    if (!model.containsAttribute("testForm")) {
      PolicyTestForm form = new PolicyTestForm();
      HttpSession session = request.getSession(false);
      if (session != null) {
        form.setTenantId(attributeAsString(session.getAttribute("tenantId")));
        form.setUserId(attributeAsString(session.getAttribute("userId")));
        form.setGroupIds(joinCollection(session.getAttribute("groupIds")));
        form.setCountryCode(attributeAsString(session.getAttribute("countryCode")));
        form.setClientIp(attributeAsString(session.getAttribute("clientIp")));
        form.setDate(attributeAsString(session.getAttribute("lastTestDate")));
        form.setTime(attributeAsString(session.getAttribute("lastTestTime")));
        form.setZoneId(attributeAsString(session.getAttribute("lastTestZone")));
      }
      model.addAttribute("testForm", form);
    }
    PolicyTestForm form = (PolicyTestForm) model.asMap().get("testForm");
    if (!model.containsAttribute("securityActionForm")) {
      SecurityLevelActionForm actionForm = new SecurityLevelActionForm();
      if (form != null) {
        actionForm.setTenantId(form.getTenantId());
        actionForm.setUserId(form.getUserId());
      }
      model.addAttribute("securityActionForm", actionForm);
    }
    model.addAttribute("policies", policyAdminService.findAllPolicies());
    model.addAttribute("conditionTypes", PolicyConditionType.values());
    model.addAttribute("effects", PolicyEffect.values());
    model.addAttribute("zoneId", ZoneId.systemDefault().getId());
    enrichSessionAttributes(model, request.getSession(false));
    populateSecurityLevel(model, form);
    if (!model.containsAttribute("tenantSessionExpireForm")) {
      SessionExpirationForm tenantExpireForm = new SessionExpirationForm();
      if (form != null) {
        tenantExpireForm.setTenantId(form.getTenantId());
      }
      model.addAttribute("tenantSessionExpireForm", tenantExpireForm);
    }
    if (!model.containsAttribute("tenantGroupExpireForm")) {
      SessionExpirationForm tenantGroupExpireForm = new SessionExpirationForm();
      if (form != null) {
        tenantGroupExpireForm.setTenantId(form.getTenantId());
        tenantGroupExpireForm.setGroupId(form.getGroupIds());
      }
      model.addAttribute("tenantGroupExpireForm", tenantGroupExpireForm);
    }
    if (!model.containsAttribute("tenantUserExpireForm")) {
      SessionExpirationForm tenantUserExpireForm = new SessionExpirationForm();
      if (form != null) {
        tenantUserExpireForm.setTenantId(form.getTenantId());
        tenantUserExpireForm.setUserId(form.getUserId());
      }
      model.addAttribute("tenantUserExpireForm", tenantUserExpireForm);
    }
  }

  private void enrichSessionAttributes(Model model, HttpSession session) {
    if (session == null) {
      model.addAttribute("sessionAttributes", Map.of());
      return;
    }
    Map<String, Object> attributes = new LinkedHashMap<>();
    attributes.put("tenantId", session.getAttribute("tenantId"));
    attributes.put("userId", session.getAttribute("userId"));
    attributes.put("groupIds", session.getAttribute("groupIds"));
    attributes.put("countryCode", session.getAttribute("countryCode"));
    attributes.put("clientIp", session.getAttribute("clientIp"));
    attributes.put(SessionPolicyFilter.SESSION_POLICY_ID_ATTR,
        session.getAttribute(SessionPolicyFilter.SESSION_POLICY_ID_ATTR));
    attributes.put(SessionPolicyFilter.SESSION_POLICY_EFFECT_ATTR,
        session.getAttribute(SessionPolicyFilter.SESSION_POLICY_EFFECT_ATTR));
    attributes.put(SessionPolicyFilter.SESSION_SECURITY_LEVEL_ATTR,
        session.getAttribute(SessionPolicyFilter.SESSION_SECURITY_LEVEL_ATTR));
    model.addAttribute("sessionAttributes", attributes);
  }

  private void storeLastFormValues(PolicyTestForm form, HttpSession session) {
    session.setAttribute("lastTestDate", form.getDate());
    session.setAttribute("lastTestTime", form.getTime());
    session.setAttribute("lastTestZone", form.getZoneId());
  }

  private String attributeAsString(Object value) {
    if (value == null) {
      return null;
    }
    if (value instanceof java.util.Collection<?> collection) {
      return collection.stream().map(Object::toString).collect(Collectors.joining(","));
    }
    return value.toString();
  }

  private String joinCollection(Object value) {
    if (value instanceof java.util.Collection<?> collection) {
      return collection.stream().map(Object::toString)
          .collect(Collectors.joining(","));
    }
    return attributeAsString(value);
  }

  private void populateSecurityLevel(Model model, PolicyTestForm testForm) {
    if (testForm == null || !StringUtils.hasText(testForm.getTenantId())
        || !StringUtils.hasText(testForm.getUserId())) {
      model.addAttribute("securityLevelState", null);
      model.addAttribute("securityEvents", java.util.List.of());
      return;
    }
    SecurityLevelState state = securityLevelService.currentLevel(testForm.getTenantId(),
        testForm.getUserId());
    model.addAttribute("securityLevelState", state);
    model.addAttribute("securityEvents",
        securityLevelService.recentActions(testForm.getTenantId(), testForm.getUserId()));
  }

  private PolicyCreationForm mapPolicyToForm(SessionPolicy policy) {
    PolicyCreationForm form = new PolicyCreationForm();
    form.setName(policy.name());
    form.setPriority(policy.order());
    form.setActive(policy.status() == PolicyStatus.ACTIVE);

    List<SessionPolicyScope> assignments = policy.assignments();
    List<String> tenantIncludes = new ArrayList<>();
    List<String> groupIncludes = new ArrayList<>();
    List<String> groupExcludes = new ArrayList<>();
    List<String> userIncludes = new ArrayList<>();
    List<String> userExcludes = new ArrayList<>();

    for (SessionPolicyScope scope : assignments) {
      if (!scope.isPolicyScope() || !StringUtils.hasText(scope.scopeValue())) {
        continue;
      }
      boolean excluded = scope.scopeRole() == PolicyScopeRole.EXCLUDE;
      String value = scope.scopeValue().trim();
      switch (scope.scopeType()) {
        case TENANT -> {
          if (!excluded) {
            tenantIncludes.add(value);
          }
        }
        case GROUP -> {
          if (excluded) {
            groupExcludes.add(value);
          } else {
            groupIncludes.add(value);
          }
        }
        case USER -> {
          if (excluded) {
            userExcludes.add(value);
          } else {
            userIncludes.add(value);
          }
        }
      }
    }

    if (!tenantIncludes.isEmpty()) {
      form.setTenantId(tenantIncludes.getFirst());
    }
    form.setGroupIds(joinCsv(groupIncludes));
    form.setExcludedGroupIds(joinCsv(groupExcludes));
    form.setUserIds(joinCsv(userIncludes));
    form.setExcludedUserIds(joinCsv(userExcludes));

    if (!policy.rules().isEmpty()) {
      SessionPolicyRule rule = policy.rules().getFirst();
      form.setConditionType(rule.conditionType());
      form.setEffect(rule.effect());
      form.setMaxSessions(rule.sessionMaxSessions() == 0 ? null : rule.sessionMaxSessions());
      form.setMaxIdleMinutes(rule.sessionIdleTimeoutMinutes());
      form.setMaxDurationMinutes(rule.sessionMaxLifetimeMinutes());
      populateConditionFields(form, rule);
    }
    return form;
  }

  private void populateConditionFields(PolicyCreationForm form, SessionPolicyRule rule) {
    try {
      if (rule.conditionType() == PolicyConditionType.TIME_WINDOW) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setTimeStart(textOrNull(node, "start"));
        form.setTimeEnd(textOrNull(node, "end"));
        form.setTimeZoneId(textOrNull(node, "zone"));
      } else if (rule.conditionType() == PolicyConditionType.IP_RANGE) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setIpCidrs(arrayToLines(node == null ? null : node.get("cidr")));
      } else if (rule.conditionType() == PolicyConditionType.LOCATION) {
        JsonNode node = objectMapper.readTree(rule.conditionValue());
        form.setCountries(arrayToLines(node == null ? null : node.get("countries")));
      }
    } catch (JsonProcessingException ex) {
      form.setTimeStart(null);
      form.setTimeEnd(null);
      form.setTimeZoneId(null);
      form.setIpCidrs(null);
      form.setCountries(null);
    }
  }

  private String textOrNull(JsonNode node, String field) {
    if (node == null) {
      return null;
    }
    JsonNode value = node.get(field);
    if (value == null || value.isNull()) {
      return null;
    }
    String text = value.asText();
    return StringUtils.hasText(text) ? text : null;
  }

  private String arrayToLines(JsonNode arrayNode) {
    if (arrayNode == null || !arrayNode.isArray() || arrayNode.isEmpty()) {
      return null;
    }
    List<String> values = new ArrayList<>();
    arrayNode.forEach(element -> {
      if (element != null && !element.isNull() && StringUtils.hasText(element.asText())) {
        values.add(element.asText().trim());
      }
    });
    return values.isEmpty() ? null : String.join("\n", values);
  }

  private String joinCsv(List<String> values) {
    if (values == null || values.isEmpty()) {
      return null;
    }
    return values.stream()
        .filter(StringUtils::hasText)
        .map(String::trim)
        .collect(Collectors.joining(","));
  }
}

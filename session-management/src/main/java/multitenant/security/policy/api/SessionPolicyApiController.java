package multitenant.security.policy.api;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import multitenant.security.policy.api.dto.PolicyEvaluationRequest;
import multitenant.security.policy.api.dto.PolicyEvaluationResponse;
import multitenant.security.policy.api.dto.PolicySummaryResponse;
import multitenant.security.policy.api.dto.SessionPolicyResponse;
import multitenant.security.policy.api.dto.SessionPolicyUpsertRequest;
import multitenant.security.policy.application.admin.PolicyAdminService;
import multitenant.security.policy.application.admin.PolicyTestOutcome;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.web.dto.PolicyCreationForm;
import multitenant.security.policy.web.dto.PolicyTestForm;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session-management/policies")
@Tag(name = "Session Policies", description = "Session policy administration APIs")
@SecurityRequirement(name = SessionManagementOpenApiConfiguration.SECURITY_SCHEME_NAME)
@Validated
public class SessionPolicyApiController {

  private final PolicyAdminService policyAdminService;

  public SessionPolicyApiController(PolicyAdminService policyAdminService) {
    this.policyAdminService = policyAdminService;
  }

  @GetMapping
  @Operation(summary = "List policies", description = "Returns summaries of all configured session policies.")
  public List<PolicySummaryResponse> listPolicies() {
    return policyAdminService.findAllPolicies().stream()
        .map(PolicySummaryResponse::from)
        .toList();
  }

  @GetMapping("/{policyId}")
  @Operation(summary = "Get policy detail", description = "Returns full detail of the given policy, including assignments and rules.")
  public SessionPolicyResponse getPolicy(@PathVariable Long policyId) {
    SessionPolicy policy = policyAdminService.getPolicy(policyId);
    return SessionPolicyResponse.from(policy);
  }

  @PostMapping
  @Operation(summary = "Create policy", description = "Creates a new session policy for the given tenant.")
  public ResponseEntity<SessionPolicyResponse> createPolicy(
      @Valid @RequestBody SessionPolicyUpsertRequest request) {
    PolicyCreationForm form = request.toForm();
    SessionPolicy created = policyAdminService.createPolicy(form);
    return ResponseEntity
        .created(URI.create("/api/session-management/policies/" + created.id()))
        .body(SessionPolicyResponse.from(created));
  }

  @PutMapping("/{policyId}")
  @Operation(summary = "Update policy", description = "Replaces a policy definition with the provided payload.")
  public SessionPolicyResponse updatePolicy(@PathVariable Long policyId,
      @Valid @RequestBody SessionPolicyUpsertRequest request) {
    PolicyCreationForm form = request.toForm();
    SessionPolicy updated = policyAdminService.updatePolicy(policyId, form);
    return SessionPolicyResponse.from(updated);
  }

  @PostMapping("/{policyId}/toggle")
  @Operation(summary = "Toggle policy", description = "Toggles the active status of the given policy.")
  public ResponseEntity<Void> togglePolicy(@PathVariable Long policyId) {
    policyAdminService.togglePolicy(policyId);
    return ResponseEntity.accepted().build();
  }

  @PostMapping("/{policyId}/rules/{ruleId}/toggle")
  @Operation(summary = "Toggle rule", description = "Toggles the active status of the given policy rule.")
  public ResponseEntity<Void> toggleRule(@PathVariable Long policyId, @PathVariable Long ruleId) {
    policyAdminService.toggleRule(policyId, ruleId);
    return ResponseEntity.accepted().build();
  }

  @DeleteMapping("/{policyId}")
  @Operation(summary = "Delete policy", description = "Deletes the given session policy.")
  public ResponseEntity<Void> deletePolicy(@PathVariable Long policyId) {
    policyAdminService.deletePolicy(policyId);
    return ResponseEntity.noContent().build();
  }

  @PostMapping("/evaluate")
  @Operation(summary = "Evaluate policy", description = "Evaluates policies against the provided context.")
  public PolicyEvaluationResponse evaluate(
      @Valid @RequestBody PolicyEvaluationRequest request) {
    PolicyTestForm form = request.toForm();
    PolicyTestOutcome outcome = policyAdminService.evaluatePolicy(form);
    return PolicyEvaluationResponse.from(outcome.result());
  }
}

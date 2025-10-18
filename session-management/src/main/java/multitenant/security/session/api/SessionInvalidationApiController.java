package multitenant.security.session.api;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import multitenant.security.session.api.dto.SessionExpirationResponse;
import multitenant.security.session.SessionInvalidationService;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.util.StringUtils;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session-management/sessions")
@Tag(name = "Sessions", description = "Session invalidation APIs")
@SecurityRequirement(name = SessionManagementOpenApiConfiguration.SECURITY_SCHEME_NAME)
@Validated
@RequiredArgsConstructor
public class SessionInvalidationApiController {

  private final SessionInvalidationService sessionInvalidationService;

  @PostMapping("/expire/tenant/{tenantId}")
  @PreAuthorize("@tenantAccessChecker.canManageTenant(#tenantId)")
  @Operation(summary = "Expire tenant sessions", description = "Expires all sessions that belong to the given tenant.")
  public ResponseEntity<SessionExpirationResponse> expireTenant(@PathVariable String tenantId) {
    requireText(tenantId, "tenantId");
    Set<String> removed = sessionInvalidationService.expireTenantSessions(tenantId.trim());
    String message = "요청이 처리되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  @PostMapping("/expire/group/{tenantId}/{group}")
  @PreAuthorize("@tenantAccessChecker.canManageGroup(#tenantId, #group)")
  @Operation(summary = "Expire tenant group sessions", description = "Expires sessions that belong to both the tenant and the specified group.")
  public ResponseEntity<SessionExpirationResponse> expireGroup(
      @PathVariable String tenantId,
      @PathVariable String group) {
    requireText(tenantId, "tenantId");
    requireText(group, "group");
    Set<String> removed = sessionInvalidationService.expireTenantGroupSessions(
        tenantId.trim(), group.trim());
    String message = "요청이 처리되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  @PostMapping("/expire/user/{tenantId}/{userId}")
  @PreAuthorize("@tenantAccessChecker.canManageUser(#tenantId, #userId)")
  @Operation(summary = "Expire user sessions", description = "Expires sessions that belong to the specified tenant and user.")
  public ResponseEntity<SessionExpirationResponse> expireUser(
      @PathVariable String tenantId,
      @PathVariable String userId) {
    requireText(tenantId, "tenantId");
    requireText(userId, "userId");
    Set<String> removed = sessionInvalidationService.expireTenantUserSessions(
        tenantId.trim(), userId.trim());
    String message = "요청이 처리되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  private void requireText(String value, String label) {
    if (!StringUtils.hasText(value)) {
      throw new IllegalArgumentException(label + " 값은 필수입니다.");
    }
  }
}

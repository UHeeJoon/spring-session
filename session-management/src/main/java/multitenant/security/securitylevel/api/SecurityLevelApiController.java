package multitenant.security.securitylevel.api;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.List;
import multitenant.security.securitylevel.SecurityLevelState;
import multitenant.security.securitylevel.api.dto.SecurityLevelEventRequest;
import multitenant.security.securitylevel.api.dto.SecurityLevelStateResponse;
import multitenant.security.securitylevel.api.dto.UserActionEventResponse;
import multitenant.security.securitylevel.service.SecurityLevelService;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session-management/security-levels")
@Tag(name = "Security Risk", description = "Security risk level and event APIs")
@SecurityRequirement(name = SessionManagementOpenApiConfiguration.SECURITY_SCHEME_NAME)
@Validated
public class SecurityLevelApiController {

  private final SecurityLevelService securityLevelService;

  public SecurityLevelApiController(SecurityLevelService securityLevelService) {
    this.securityLevelService = securityLevelService;
  }

  @GetMapping("/{tenantId}/{userId}")
  @Operation(summary = "Get security level", description = "Returns the current security level state for the given tenant and user.")
  public SecurityLevelStateResponse getSecurityLevel(@PathVariable String tenantId,
      @PathVariable String userId) {
    SecurityLevelState state = securityLevelService.currentLevel(tenantId, userId);
    return SecurityLevelStateResponse.from(state);
  }

  @GetMapping("/{tenantId}/{userId}/events")
  @Operation(summary = "List recent events", description = "Returns the most recent security events for the given tenant and user.")
  public List<UserActionEventResponse> recentEvents(@PathVariable String tenantId,
      @PathVariable String userId,
      @RequestParam(name = "limit", defaultValue = "10") @Min(1) @Max(100) int limit) {
    return securityLevelService.recentActions(tenantId, userId, limit).stream()
        .map(UserActionEventResponse::from)
        .toList();
  }

  @PostMapping("/events")
  @Operation(summary = "Register security event", description = "Registers a new user action event and recalculates the security level.")
  public ResponseEntity<SecurityLevelStateResponse> registerEvent(
      @Valid @RequestBody SecurityLevelEventRequest request) {
    SecurityLevelState state = securityLevelService.registerAction(
        request.tenantId(),
        request.userId(),
        request.actionType(),
        request.detail());
    return ResponseEntity.accepted().body(SecurityLevelStateResponse.from(state));
  }
}

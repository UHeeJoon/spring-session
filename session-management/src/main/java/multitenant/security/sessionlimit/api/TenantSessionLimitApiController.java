package multitenant.security.sessionlimit.api;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Optional;
import multitenant.security.sessionlimit.api.dto.TenantSessionLimitRequest;
import multitenant.security.sessionlimit.api.dto.TenantSessionLimitResponse;
import multitenant.security.sessionlimit.domain.TenantSessionLimit;
import multitenant.security.sessionlimit.service.TenantSessionLimitService;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session-management/session-limits")
@Tag(name = "Session Limits", description = "Tenant session limit management APIs")
@SecurityRequirement(name = SessionManagementOpenApiConfiguration.SECURITY_SCHEME_NAME)
@Validated
public class TenantSessionLimitApiController {

  private final TenantSessionLimitService tenantSessionLimitService;

  public TenantSessionLimitApiController(TenantSessionLimitService tenantSessionLimitService) {
    this.tenantSessionLimitService = tenantSessionLimitService;
  }

  @GetMapping
  @Operation(summary = "List tenant session limits")
  public List<TenantSessionLimitResponse> list() {
    return tenantSessionLimitService.findAll().stream()
        .map(TenantSessionLimitResponse::from)
        .toList();
  }

  @GetMapping("/{tenantId}")
  @Operation(summary = "Get tenant session limit")
  public ResponseEntity<TenantSessionLimitResponse> get(@PathVariable String tenantId) {
    Optional<TenantSessionLimit> found = tenantSessionLimitService.findByTenant(tenantId);
    return found.map(TenantSessionLimitResponse::from)
        .map(ResponseEntity::ok)
        .orElseGet(() -> ResponseEntity.notFound().build());
  }

  @PostMapping("/{tenantId}")
  @Operation(summary = "Upsert tenant session limit")
  public ResponseEntity<TenantSessionLimitResponse> upsert(
      @PathVariable String tenantId,
      @Valid @RequestBody TenantSessionLimitRequest request) {
    TenantSessionLimit saved = tenantSessionLimitService.upsert(
        tenantId,
        safeValue(request.maxSessions()),
        safeValue(request.maxIdleSeconds()),
        safeValue(request.maxDurationSeconds())
    );
    return ResponseEntity.ok(TenantSessionLimitResponse.from(saved));
  }

  @DeleteMapping("/{tenantId}")
  @Operation(summary = "Delete tenant session limit")
  public ResponseEntity<Void> delete(@PathVariable String tenantId) {
    boolean removed = tenantSessionLimitService.delete(tenantId);
    return removed ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
  }

  private int safeValue(Integer value) {
    return value == null ? 0 : Math.max(0, value);
  }
}

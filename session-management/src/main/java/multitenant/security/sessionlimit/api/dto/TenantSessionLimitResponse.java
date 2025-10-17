package multitenant.security.sessionlimit.api.dto;

import multitenant.security.sessionlimit.domain.TenantSessionLimit;

public record TenantSessionLimitResponse(
    String tenantId,
    int maxSessions,
    int maxIdleSeconds,
    int maxDurationSeconds
) {

  public static TenantSessionLimitResponse from(TenantSessionLimit entity) {
    return new TenantSessionLimitResponse(
        entity.getTenantId(),
        entity.getMaxSessions(),
        entity.getMaxIdleSeconds(),
        entity.getMaxDurationSeconds()
    );
  }
}

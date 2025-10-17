package multitenant.security.session;

import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

@Component
public class SessionPrincipalRegistry {

  private final ConcurrentMap<String, Set<String>> principalsByTenant = new ConcurrentHashMap<>();

  public void register(String tenantId, String principalKey) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
      return;
    }
    String normalizedTenant = normalizeTenant(tenantId);
    principalsByTenant.computeIfAbsent(normalizedTenant, key -> ConcurrentHashMap.newKeySet())
        .add(principalKey);
  }

  public Set<String> principalsForTenant(String tenantId) {
    if (!StringUtils.hasText(tenantId)) {
      return Set.of();
    }
    return Set.copyOf(principalsByTenant.getOrDefault(normalizeTenant(tenantId), Set.of()));
  }

  public void unregisterIfEmpty(String tenantId, String principalKey, boolean hasRemaining) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
      return;
    }
    String normalizedTenant = normalizeTenant(tenantId);
    principalsByTenant.computeIfPresent(normalizedTenant, (key, principals) -> {
      if (!hasRemaining) {
        principals.remove(principalKey);
      }
      return principals.isEmpty() ? null : principals;
    });
  }

  private String normalizeTenant(String tenantId) {
    return tenantId.trim().toLowerCase(Locale.ROOT);
  }
}

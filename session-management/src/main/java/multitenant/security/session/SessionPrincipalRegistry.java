package multitenant.security.session;

import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * InMemory 기반 세션 프린시펄 레지스트리.
 *
 * <p>단일 서버 환경에서 사용하기 위한 간단한 구현입니다.
 * 분산 환경에서는 {@link RedisSessionPrincipalRegistry}를 사용하세요.</p>
 * <p>HybridPrincipalRegistry의 폴백 저장소로도 사용됩니다.</p>
 */
@Component("inMemoryPrincipalRegistry")
public class SessionPrincipalRegistry implements PrincipalRegistry {

  private final ConcurrentMap<String, Set<String>> principalsByTenant = new ConcurrentHashMap<>();

  @Override
  public void register(String tenantId, String principalKey) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(principalKey)) {
      return;
    }
    String normalizedTenant = normalizeTenant(tenantId);
    principalsByTenant.computeIfAbsent(normalizedTenant, key -> ConcurrentHashMap.newKeySet())
        .add(principalKey);
  }

  @Override
  public Set<String> principalsForTenant(String tenantId) {
    if (!StringUtils.hasText(tenantId)) {
      return Set.of();
    }
    return Set.copyOf(principalsByTenant.getOrDefault(normalizeTenant(tenantId), Set.of()));
  }

  @Override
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

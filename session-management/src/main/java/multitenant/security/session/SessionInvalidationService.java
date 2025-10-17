package multitenant.security.session;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
public class SessionInvalidationService {

  private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;
  private final SessionPrincipalRegistry sessionPrincipalRegistry;

  public SessionInvalidationService(
      FindByIndexNameSessionRepository<? extends Session> sessionRepository,
      SessionPrincipalRegistry sessionPrincipalRegistry) {
    this.sessionRepository = sessionRepository;
    this.sessionPrincipalRegistry = sessionPrincipalRegistry;
  }

  public Set<String> expireTenantSessions(String tenantId) {
    if (!StringUtils.hasText(tenantId)) {
      return Set.of();
    }
    String normalizedTenant = tenantId.trim();
    Set<String> principals = sessionPrincipalRegistry.principalsForTenant(normalizedTenant);
    if (principals.isEmpty()) {
      return Set.of();
    }
    Set<String> removed = new LinkedHashSet<>();
    principals.forEach(principal -> removed.addAll(
        invalidateByPrincipal(normalizedTenant, principal, session -> true)));
    return Set.copyOf(removed);
  }

  public Set<String> expireTenantGroupSessions(String tenantId, String groupId) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(groupId)) {
      return Set.of();
    }
    String normalizedTenant = tenantId.trim();
    Set<String> principals = sessionPrincipalRegistry.principalsForTenant(normalizedTenant);
    if (principals.isEmpty()) {
      return Set.of();
    }
    String targetGroup = groupId.trim().toLowerCase(Locale.ROOT);
    Set<String> removed = new LinkedHashSet<>();
    principals.forEach(principal -> removed.addAll(
        invalidateByPrincipal(normalizedTenant, principal,
            session -> extractGroups(session).contains(targetGroup))));
    return Set.copyOf(removed);
  }

  public Set<String> expireTenantUserSessions(String tenantId, String userId) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(userId)) {
      return Set.of();
    }
    String normalizedTenant = tenantId.trim();
    String principalKey = principalKey(normalizedTenant, userId);
    return Set.copyOf(invalidateByPrincipal(normalizedTenant, principalKey, session -> true));
  }

  private Set<String> invalidateByPrincipal(String tenantId, String principalKey,
      Predicate<Session> matcher) {
    Map<String, ? extends Session> sessions = sessionRepository
        .findByIndexNameAndIndexValue(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, principalKey);
    if (sessions == null || sessions.isEmpty()) {
      sessionPrincipalRegistry.unregisterIfEmpty(tenantId, principalKey, false);
      return Set.of();
    }
    Set<String> removed = new LinkedHashSet<>();
    sessions.forEach((sessionId, session) -> {
      if (matcher.test(session)) {
        sessionRepository.deleteById(sessionId);
        removed.add(sessionId);
      }
    });
    Map<String, ? extends Session> remaining = sessionRepository
        .findByIndexNameAndIndexValue(SessionLimitSupport.SESSION_INDEX_KEY_ATTRIBUTE, principalKey);
    boolean hasRemaining = remaining != null && !remaining.isEmpty();
    sessionPrincipalRegistry.unregisterIfEmpty(tenantId, principalKey, hasRemaining);
    return removed;
  }

  @SuppressWarnings("unchecked")
  private Set<String> extractGroups(Session session) {
    Object attr = session.getAttribute("groupIds");
    if (attr instanceof Collection<?> collection) {
      return collection.stream()
          .map(Object::toString)
          .map(value -> value.trim().toLowerCase())
          .collect(Collectors.toSet());
    }
    if (attr instanceof String str && StringUtils.hasText(str)) {
      return Set.of(str.trim().toLowerCase());
    }
    Object legacy = session.getAttribute("groups");
    if (legacy instanceof Collection<?> collection) {
      return collection.stream()
          .map(Object::toString)
          .map(value -> value.trim().toLowerCase())
          .collect(Collectors.toSet());
    }
    return Set.of();
  }

  private String principalKey(String tenantId, String userId) {
    return (tenantId.trim() + ":" + userId.trim()).toLowerCase(Locale.ROOT);
  }
}

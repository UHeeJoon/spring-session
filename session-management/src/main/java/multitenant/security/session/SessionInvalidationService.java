package multitenant.security.session;

import java.util.Collection;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import multitenant.security.sessionlimit.service.TenantSessionLimitService;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
public class SessionInvalidationService {

  private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;

  public SessionInvalidationService(
      FindByIndexNameSessionRepository<? extends Session> sessionRepository) {
    this.sessionRepository = sessionRepository;
  }

  public void expireTenantSessions(String tenantId) {
    if (!StringUtils.hasText(tenantId)) {
      return;
    }
    Map<String, ? extends Session> sessions = sessionRepository
        .findByIndexNameAndIndexValue(
            TenantSessionLimitService.SESSION_INDEX_KEY_ATTRIBUTE,
            tenantId.trim());
    if (sessions == null || sessions.isEmpty()) {
      return;
    }
    sessions.keySet().forEach(sessionRepository::deleteById);
  }

  public void expireTenantGroupSessions(String tenantId, String groupId) {
    if (!StringUtils.hasText(tenantId) || !StringUtils.hasText(groupId)) {
      return;
    }
    Map<String, ? extends Session> sessions = sessionRepository
        .findByIndexNameAndIndexValue(
            TenantSessionLimitService.SESSION_INDEX_KEY_ATTRIBUTE,
            tenantId.trim());
    if (sessions == null || sessions.isEmpty()) {
      return;
    }
    String targetGroup = groupId.trim().toLowerCase();
    sessions.forEach((sessionId, session) -> {
      Set<String> groups = extractGroups(session);
      if (groups.contains(targetGroup)) {
        sessionRepository.deleteById(sessionId);
      }
    });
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
}

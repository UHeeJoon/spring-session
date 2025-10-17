package multitenant.security.session.api.dto;

import java.time.Instant;
import java.util.Set;

public record SessionExpirationResponse(
    int expired,
    Set<String> sessionIds,
    String message,
    Instant timestamp
) {

  public static SessionExpirationResponse of(Set<String> sessionIds, String message) {
    Set<String> safeIds = Set.copyOf(sessionIds);
    return new SessionExpirationResponse(safeIds.size(), safeIds, message, Instant.now());
  }
}

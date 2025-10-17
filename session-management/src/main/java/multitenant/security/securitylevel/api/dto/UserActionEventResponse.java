package multitenant.security.securitylevel.api.dto;

import java.time.Instant;
import multitenant.security.securitylevel.UserActionEvent;

public record UserActionEventResponse(
    String tenantId,
    String userId,
    String actionType,
    String detail,
    Instant occurredAt
) {

  public static UserActionEventResponse from(UserActionEvent event) {
    return new UserActionEventResponse(
        event.tenantId(),
        event.userId(),
        event.actionType(),
        event.actionDetail(),
        event.timestamp()
    );
  }
}

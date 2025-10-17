package multitenant.security.securitylevel.api.dto;

import java.time.Instant;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.SecurityLevelState;

public record SecurityLevelStateResponse(
    SecurityLevel level,
    Instant expiresAt,
    int score
) {

  public static SecurityLevelStateResponse from(SecurityLevelState state) {
    return new SecurityLevelStateResponse(
        state.level(),
        state.expiresAt(),
        state.score()
    );
  }
}

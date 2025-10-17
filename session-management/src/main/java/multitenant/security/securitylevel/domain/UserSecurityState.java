package multitenant.security.securitylevel.domain;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import multitenant.security.securitylevel.SecurityLevel;
import multitenant.security.securitylevel.SecurityLevelState;

@Getter
@Entity
@Table(name = "security_level_state")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class UserSecurityState {

  @EmbeddedId
  private UserSecurityStateId id;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, length = 16)
  private SecurityLevel level;

  @Column(name = "expires_at", nullable = false)
  private Instant expiresAt;

  @Column(nullable = false)
  private int score;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  private UserSecurityState(UserSecurityStateId id, SecurityLevel level, Instant expiresAt,
      int score, Instant updatedAt) {
    this.id = id;
    this.level = level;
    this.expiresAt = expiresAt;
    this.score = score;
    this.updatedAt = updatedAt;
  }

  public static UserSecurityState initialize(String tenantId, String userId, SecurityLevel level,
      Instant expiresAt, int score, Instant updatedAt) {
    return new UserSecurityState(new UserSecurityStateId(tenantId, userId),
        level == null ? SecurityLevel.LOW : level,
        expiresAt,
        score,
        updatedAt);
  }

  public void update(SecurityLevel level, Instant expiresAt, int score, Instant timestamp) {
    this.level = level;
    this.expiresAt = expiresAt;
    this.score = score;
    this.updatedAt = timestamp;
  }

  public boolean isExpired(Instant now) {
    return expiresAt != null && expiresAt.isBefore(now);
  }

  public SecurityLevelState snapshot() {
    return new SecurityLevelState(level, expiresAt, score);
  }

  public String tenantId() {
    return id.tenantId();
  }

  public String userId() {
    return id.userId();
  }
}

package multitenant.security.securitylevel.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Entity
@Table(name = "security_level_event", indexes = {
    @Index(name = "idx_security_event_user", columnList = "tenant_id, user_id, occurred_at")
})
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class UserSecurityEvent {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "tenant_id", nullable = false, length = 64)
  private String tenantId;

  @Column(name = "user_id", nullable = false, length = 64)
  private String userId;

  @Column(name = "action_type", nullable = false, length = 64)
  private String actionType;

  @Column(name = "action_detail", length = 255)
  private String actionDetail;

  @Column(name = "occurred_at", nullable = false)
  private Instant occurredAt;

  private UserSecurityEvent(String tenantId, String userId, String actionType, String actionDetail,
      Instant occurredAt) {
    this.tenantId = tenantId;
    this.userId = userId;
    this.actionType = actionType;
    this.actionDetail = actionDetail;
    this.occurredAt = occurredAt;
  }

  public static UserSecurityEvent create(String tenantId, String userId, String actionType,
      String actionDetail, Instant occurredAt) {
    return new UserSecurityEvent(
        tenantId,
        userId,
        actionType,
        actionDetail,
        occurredAt
    );
  }
}

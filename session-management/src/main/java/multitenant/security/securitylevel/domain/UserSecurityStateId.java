package multitenant.security.securitylevel.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serializable;
import java.util.Objects;

@Embeddable
public final class UserSecurityStateId implements Serializable {

  @Column(name = "tenant_id", length = 64, nullable = false)
  private String tenantId;

  @Column(name = "user_id", length = 64, nullable = false)
  private String userId;

  public UserSecurityStateId() {
  }

  public UserSecurityStateId(String tenantId, String userId) {
    this.tenantId = tenantId;
    this.userId = userId;
  }

  public String tenantId() {
    return tenantId;
  }

  public String userId() {
    return userId;
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof UserSecurityStateId that)) {
      return false;
    }
    return Objects.equals(tenantId, that.tenantId)
        && Objects.equals(userId, that.userId);
  }

  @Override
  public int hashCode() {
    return Objects.hash(tenantId, userId);
  }
}

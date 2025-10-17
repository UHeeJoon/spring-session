package multitenant.security.policy.web.dto;

import java.io.Serializable;

public class SessionExpirationForm implements Serializable {

  private String tenantId;
  private String groupId;
  private String userId;

  public String getTenantId() {
    return tenantId;
  }

  public void setTenantId(String tenantId) {
    this.tenantId = tenantId;
  }

  public String getGroupId() {
    return groupId;
  }

  public void setGroupId(String groupId) {
    this.groupId = groupId;
  }

  public String getUserId() {
    return userId;
  }

  public void setUserId(String userId) {
    this.userId = userId;
  }
}

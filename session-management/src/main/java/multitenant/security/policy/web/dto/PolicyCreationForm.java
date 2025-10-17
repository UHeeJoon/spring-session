package multitenant.security.policy.web.dto;

import java.io.Serializable;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;

@Getter
@Setter
@NoArgsConstructor
public class PolicyCreationForm implements Serializable {

  private String name;
  private String tenantId;
  private PolicyConditionType conditionType;
  private PolicyEffect effect;
  private Integer priority = 100;
  private boolean active = true;
  private String timeStart;
  private String timeEnd;
  private String timeZoneId;
  private String ipCidrs;
  private String countries;
  private String groupIds;
  private String userIds;
  private String excludedGroupIds;
  private String excludedUserIds;
  private Integer maxSessions;
  private Integer maxIdleMinutes;
  private Integer maxDurationMinutes;
}

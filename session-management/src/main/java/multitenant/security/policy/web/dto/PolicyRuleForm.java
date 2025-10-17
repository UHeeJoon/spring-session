package multitenant.security.policy.web.dto;

import java.io.Serializable;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.domain.PolicyStatus;

public class PolicyRuleForm implements Serializable {

  private Long policyId;
  private Long ruleId;
  private String name;
  private PolicyConditionType conditionType;
  private PolicyEffect effect;
  private PolicyStatus status;
  private String timeStart;
  private String timeEnd;
  private String timeZoneId;
  private String ipCidrs;
  private String countries;
  private Integer maxSessions;
  private Integer maxIdleMinutes;
  private Integer maxDurationMinutes;

  public Long getPolicyId() {
    return policyId;
  }

  public void setPolicyId(Long policyId) {
    this.policyId = policyId;
  }

  public Long getRuleId() {
    return ruleId;
  }

  public void setRuleId(Long ruleId) {
    this.ruleId = ruleId;
  }

  public String getName() {
    return name;
  }

  public void setName(String name) {
    this.name = name;
  }

  public PolicyConditionType getConditionType() {
    return conditionType;
  }

  public void setConditionType(PolicyConditionType conditionType) {
    this.conditionType = conditionType;
  }

  public PolicyEffect getEffect() {
    return effect;
  }

  public void setEffect(PolicyEffect effect) {
    this.effect = effect;
  }

  public PolicyStatus getStatus() {
    return status;
  }

  public void setStatus(PolicyStatus status) {
    this.status = status;
  }

  public String getTimeStart() {
    return timeStart;
  }

  public void setTimeStart(String timeStart) {
    this.timeStart = timeStart;
  }

  public String getTimeEnd() {
    return timeEnd;
  }

  public void setTimeEnd(String timeEnd) {
    this.timeEnd = timeEnd;
  }

  public String getTimeZoneId() {
    return timeZoneId;
  }

  public void setTimeZoneId(String timeZoneId) {
    this.timeZoneId = timeZoneId;
  }

  public String getIpCidrs() {
    return ipCidrs;
  }

  public void setIpCidrs(String ipCidrs) {
    this.ipCidrs = ipCidrs;
  }

  public String getCountries() {
    return countries;
  }

  public void setCountries(String countries) {
    this.countries = countries;
  }

  public Integer getMaxSessions() {
    return maxSessions;
  }

  public void setMaxSessions(Integer maxSessions) {
    this.maxSessions = maxSessions;
  }

  public Integer getMaxIdleMinutes() {
    return maxIdleMinutes;
  }

  public void setMaxIdleMinutes(Integer maxIdleMinutes) {
    this.maxIdleMinutes = maxIdleMinutes;
  }

  public Integer getMaxDurationMinutes() {
    return maxDurationMinutes;
  }

  public void setMaxDurationMinutes(Integer maxDurationMinutes) {
    this.maxDurationMinutes = maxDurationMinutes;
  }
}

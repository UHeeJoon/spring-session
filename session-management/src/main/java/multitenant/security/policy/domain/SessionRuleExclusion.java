package multitenant.security.policy.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Entity
@Table(name = "session_rule_exclusions")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionRuleExclusion {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "rule_id", nullable = false)
  private SessionPolicyRule rule;

  @Enumerated(EnumType.STRING)
  @Column(name = "subject_type", nullable = false, length = 16)
  private PolicyScopeType scopeType = PolicyScopeType.USER;

  @Column(name = "subject_value", nullable = false, length = 128)
  private String scopeValue;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false)
  private Long createdBy;

  private SessionRuleExclusion(SessionPolicyRule rule, PolicyScopeType scopeType, String scopeValue,
      Instant createdAt, Long createdBy) {
    this.rule = rule;
    this.scopeType = scopeType;
    this.scopeValue = scopeValue == null ? null : scopeValue.trim();
    this.createdAt = createdAt;
    this.createdBy = createdBy;
  }

  public static SessionRuleExclusion create(SessionPolicyRule rule, PolicyScopeType scopeType,
      String scopeValue, Instant createdAt, Long createdBy) {
    return new SessionRuleExclusion(rule, scopeType, scopeValue, createdAt, createdBy);
  }

  void attachTo(SessionPolicyRule rule) {
    this.rule = rule;
  }

  void detach() {
    this.rule = null;
  }

  public boolean matchesUser(String userId) {
    return scopeType == PolicyScopeType.USER
        && scopeValue != null
        && userId != null
        && userId.trim().equalsIgnoreCase(scopeValue.trim());
  }

  public Long id() {
    return id;
  }

  public PolicyScopeType scopeType() {
    return scopeType;
  }

  public String scopeValue() {
    return scopeValue;
  }

  public Instant createdAt() {
    return createdAt;
  }
}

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
import java.util.Locale;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Entity
@Table(name = "session_policy_scopes")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionPolicyScope {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "policy_id")
  private SessionPolicy policy;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "rule_id")
  private SessionPolicyRule rule;

  @Enumerated(EnumType.STRING)
  @Column(name = "owner_type", nullable = false, length = 16)
  private PolicyScopeOwner ownerType;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", nullable = false, length = 16)
  private PolicyScopeType scopeType;

  @Column(name = "scope_value", nullable = false, length = 128)
  private String scopeValue;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_role", nullable = false, length = 16)
  private PolicyScopeRole scopeRole;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false)
  private Long createdBy;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Column(name = "updated_by", nullable = false)
  private Long updatedBy;

  private SessionPolicyScope(SessionPolicy policy, SessionPolicyRule rule,
      PolicyScopeOwner ownerType, PolicyScopeType scopeType, String scopeValue,
      PolicyScopeRole scopeRole, Instant timestamp, Long actor) {
    this.policy = policy;
    this.rule = rule;
    this.ownerType = ownerType;
    this.scopeType = scopeType;
    this.scopeValue = scopeValue == null ? null : scopeValue.trim();
    this.scopeRole = scopeRole == null ? PolicyScopeRole.INCLUDE : scopeRole;
    this.createdAt = timestamp;
    this.createdBy = actor;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public static SessionPolicyScope policyScope(SessionPolicy policy, PolicyScopeType scopeType,
      String scopeValue, boolean excluded, Instant timestamp, Long actor) {
    return new SessionPolicyScope(
        policy,
        null,
        PolicyScopeOwner.POLICY,
        scopeType,
        scopeValue,
        excluded ? PolicyScopeRole.EXCLUDE : PolicyScopeRole.INCLUDE,
        timestamp,
        actor
    );
  }

  public static SessionPolicyScope ruleScope(SessionPolicyRule rule, PolicyScopeType scopeType,
      String scopeValue, Instant timestamp, Long actor) {
    return new SessionPolicyScope(
        null,
        rule,
        PolicyScopeOwner.RULE,
        scopeType == null ? PolicyScopeType.USER : scopeType,
        scopeValue,
        PolicyScopeRole.EXCLUDE,
        timestamp,
        actor
    );
  }

  void attachToPolicy(SessionPolicy policy) {
    this.policy = policy;
    this.rule = null;
    this.ownerType = PolicyScopeOwner.POLICY;
  }

  void attachToRule(SessionPolicyRule rule) {
    this.rule = rule;
    this.policy = null;
    this.ownerType = PolicyScopeOwner.RULE;
  }

  void detach() {
    this.policy = null;
    this.rule = null;
  }

  public boolean isPolicyScope() {
    return ownerType == PolicyScopeOwner.POLICY;
  }

  public boolean isRuleScope() {
    return ownerType == PolicyScopeOwner.RULE;
  }

  public boolean excluded() {
    return scopeRole == PolicyScopeRole.EXCLUDE;
  }

  public boolean matches(String tenantId, String userId, Iterable<String> groupIds) {
    if (scopeValue == null || scopeValue.isBlank()) {
      return false;
    }
    String normalized = scopeValue.trim();
    return switch (scopeType) {
      case TENANT -> tenantId != null && tenantId.trim().equalsIgnoreCase(normalized);
      case USER -> userId != null && userId.trim().equalsIgnoreCase(normalized);
      case GROUP -> {
        if (groupIds == null) {
          yield false;
        }
        boolean matched = false;
        for (String groupId : groupIds) {
          if (groupId != null && groupId.trim().equalsIgnoreCase(normalized)) {
            matched = true;
            break;
          }
        }
        yield matched;
      }
    };
  }

  public boolean matchesUser(String userId) {
    return scopeType == PolicyScopeType.USER
        && scopeValue != null
        && userId != null
        && userId.trim().equalsIgnoreCase(scopeValue.trim());
  }

  public String assignmentKey() {
    String value = scopeValue == null ? "" : scopeValue.trim().toLowerCase(Locale.ROOT);
    return ownerType + "|" + scopeType + "|" + scopeRole + "|" + value;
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

  public PolicyScopeRole scopeRole() {
    return scopeRole;
  }

  public Instant createdAt() {
    return createdAt;
  }

  public Instant updatedAt() {
    return updatedAt;
  }
}

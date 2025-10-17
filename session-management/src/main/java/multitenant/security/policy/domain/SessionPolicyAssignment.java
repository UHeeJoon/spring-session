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
@Table(name = "session_policy_assignments")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionPolicyAssignment {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "policy_id", nullable = false)
  private SessionPolicy policy;

  @Enumerated(EnumType.STRING)
  @Column(name = "scope_type", nullable = false, length = 16)
  private PolicyScopeType scopeType;

  @Column(name = "scope_value", nullable = false, length = 128)
  private String scopeValue;

  @Column(name = "is_excluded", nullable = false)
  private boolean excluded;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false)
  private Long createdBy;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Column(name = "updated_by", nullable = false)
  private Long updatedBy;

  private SessionPolicyAssignment(SessionPolicy policy, PolicyScopeType scopeType, String scopeValue,
      boolean excluded, Instant timestamp, Long actor) {
    this.policy = policy;
    this.scopeType = scopeType;
    this.scopeValue = scopeValue;
    this.excluded = excluded;
    this.createdAt = timestamp;
    this.createdBy = actor;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public static SessionPolicyAssignment create(SessionPolicy policy, PolicyScopeType scopeType,
      String scopeValue, boolean excluded, Instant timestamp, Long actor) {
    return new SessionPolicyAssignment(policy, scopeType,
        scopeValue == null ? null : scopeValue.trim(), excluded, timestamp, actor);
  }

  void attachTo(SessionPolicy policy) {
    this.policy = policy;
  }

  void detach() {
    this.policy = null;
  }

  public boolean excluded() {
    return excluded;
  }

  public PolicyScopeType scopeType() {
    return scopeType;
  }

  public String scopeValue() {
    return scopeValue;
  }

  public Long id() {
    return id;
  }

  public Instant createdAt() {
    return createdAt;
  }

  public Instant updatedAt() {
    return updatedAt;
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
}

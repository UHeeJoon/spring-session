package multitenant.security.policy.domain;

import jakarta.persistence.CascadeType;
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
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Entity
@Table(name = "session_policy_rules")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionPolicyRule {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "policy_id", nullable = false)
  private SessionPolicy policy;

  @Column(nullable = false, length = 200)
  private String name;

  @Column(name = "policy_rule_order", nullable = false)
  private int orderValue;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, length = 32)
  private PolicyStatus status = PolicyStatus.ACTIVE;

  @Enumerated(EnumType.STRING)
  @Column(name = "condition_type", nullable = false, length = 32)
  private PolicyConditionType conditionType;

  @Column(name = "conditions", nullable = false, length = 4000)
  private String conditionValue;

  @Enumerated(EnumType.STRING)
  @Column(name = "access", nullable = false, length = 16)
  private PolicyEffect effect = PolicyEffect.ALLOW;

  @Column(name = "session_max_lifetime_minutes")
  private Integer sessionMaxLifetimeMinutes;

  @Column(name = "session_idle_timeout_minutes")
  private Integer sessionIdleTimeoutMinutes;

  @Column(name = "session_max_sessions", nullable = false)
  private int sessionMaxSessions = 0;

  @Column(name = "persistent_cookie", nullable = false)
  private boolean persistentCookie = false;

  @Column(name = "mfa_required", nullable = false, length = 32)
  private String mfaRequired = "NOT_REQUIRED";

  @Column(name = "mfa_frequency", length = 32)
  private String mfaFrequency;

  @Column(name = "mfa_lifetime_minutes")
  private Integer mfaLifetimeMinutes;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false)
  private Long createdBy;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Column(name = "updated_by", nullable = false)
  private Long updatedBy;

  @OneToMany(mappedBy = "rule", cascade = CascadeType.ALL, orphanRemoval = true,
      fetch = FetchType.LAZY)
  private final Set<SessionPolicyScope> scopes = new LinkedHashSet<>();

  private SessionPolicyRule(SessionPolicy policy, String name, int orderValue,
      PolicyStatus status, PolicyConditionType conditionType, String conditionValue,
      PolicyEffect effect, Integer sessionMaxLifetimeMinutes, Integer sessionIdleTimeoutMinutes,
      Integer sessionMaxSessions, boolean persistentCookie, String mfaRequired, String mfaFrequency,
      Integer mfaLifetimeMinutes,
      Instant timestamp, Long actor) {
    this.policy = policy;
    this.name = name;
    this.orderValue = orderValue;
    this.status = status == null ? PolicyStatus.ACTIVE : status;
    this.conditionType = conditionType;
    this.conditionValue = conditionValue;
    this.effect = effect == null ? PolicyEffect.ALLOW : effect;
    this.sessionMaxLifetimeMinutes = normalizeMinutes(sessionMaxLifetimeMinutes);
    this.sessionIdleTimeoutMinutes = normalizeMinutes(sessionIdleTimeoutMinutes);
    this.sessionMaxSessions = sessionMaxSessions == null || sessionMaxSessions < 0
        ? 0 : sessionMaxSessions;
    this.persistentCookie = persistentCookie;
    this.mfaRequired = mfaRequired == null ? "NOT_REQUIRED" : mfaRequired;
    this.mfaFrequency = mfaFrequency;
    this.mfaLifetimeMinutes = mfaLifetimeMinutes;
    this.createdAt = timestamp;
    this.createdBy = actor;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public static SessionPolicyRule create(SessionPolicy policy, String name, int orderValue,
      PolicyStatus status, PolicyConditionType conditionType, String conditionValue,
      PolicyEffect effect, Instant timestamp, Long actor) {
    return new SessionPolicyRule(policy, name, orderValue, status, conditionType, conditionValue,
        effect, null, null, null, false, "NOT_REQUIRED", null, null, timestamp, actor);
  }

  public void applySessionLimits(Integer maxSessions, Integer idleMinutes, Integer lifetimeMinutes) {
    this.sessionMaxSessions = maxSessions == null || maxSessions < 0 ? 0 : maxSessions;
    this.sessionIdleTimeoutMinutes = normalizeMinutes(idleMinutes);
    this.sessionMaxLifetimeMinutes = normalizeMinutes(lifetimeMinutes);
  }

  void attachTo(SessionPolicy policy) {
    this.policy = policy;
  }

  void detach() {
    this.policy = null;
  }

  public void syncStatusWithPolicy(PolicyStatus parentStatus, Instant timestamp, Long actor) {
    this.status = parentStatus;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public void toggleStatus(Instant timestamp, Long actor) {
    this.status = this.status == PolicyStatus.ACTIVE ? PolicyStatus.INACTIVE : PolicyStatus.ACTIVE;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public void replaceExclusions(List<SessionPolicyScope> newExclusions) {
    scopes.stream()
        .filter(SessionPolicyScope::isRuleScope)
        .forEach(SessionPolicyScope::detach);
    scopes.removeIf(SessionPolicyScope::isRuleScope);
    if (newExclusions != null) {
      newExclusions.forEach(this::addExclusion);
    }
  }

  public void addExclusion(SessionPolicyScope exclusion) {
    if (exclusion == null) {
      return;
    }
    exclusion.attachToRule(this);
    scopes.add(exclusion);
  }

  public void updateDefinition(String name, PolicyStatus status,
      PolicyConditionType conditionType, String conditionValue, PolicyEffect effect,
      Instant timestamp, Long actor) {
    this.name = name;
    this.status = status == null ? PolicyStatus.ACTIVE : status;
    this.conditionType = conditionType;
    this.conditionValue = conditionValue;
    this.effect = effect == null ? PolicyEffect.ALLOW : effect;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
  }

  public boolean isActive() {
    return status != null && status.isActive();
  }

  public int order() {
    return orderValue;
  }

  public Long id() {
    return id;
  }

  public String name() {
    return name;
  }

  public PolicyConditionType conditionType() {
    return conditionType;
  }

  public String conditionValue() {
    return conditionValue;
  }

  public PolicyEffect effect() {
    return effect == null ? PolicyEffect.ALLOW : effect;
  }

  public PolicyStatus status() {
    return status;
  }

  public Integer sessionMaxLifetimeMinutes() {
    return sessionMaxLifetimeMinutes;
  }

  public Integer sessionIdleTimeoutMinutes() {
    return sessionIdleTimeoutMinutes;
  }

  public int sessionMaxSessions() {
    return Math.max(0, sessionMaxSessions);
  }

  public boolean persistentCookie() {
    return persistentCookie;
  }

  public String mfaRequired() {
    return mfaRequired;
  }

  public String mfaFrequency() {
    return mfaFrequency;
  }

  public Integer mfaLifetimeMinutes() {
    return mfaLifetimeMinutes;
  }

  public Instant createdAt() {
    return createdAt;
  }

  public Instant updatedAt() {
    return updatedAt;
  }

  public List<SessionPolicyScope> exclusions() {
    return scopes.stream()
        .filter(SessionPolicyScope::isRuleScope)
        .toList();
  }

  public boolean isExcludedFor(String userId) {
    if (userId == null || userId.isBlank()) {
      return false;
    }
    return scopes.stream()
        .filter(SessionPolicyScope::isRuleScope)
        .anyMatch(scope -> scope.matchesUser(userId));
  }

  private Integer normalizeMinutes(Integer candidate) {
    if (candidate == null) {
      return null;
    }
    if (candidate <= 0) {
      return null;
    }
    return candidate;
  }
}

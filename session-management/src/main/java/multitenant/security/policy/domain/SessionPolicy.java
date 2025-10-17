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
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Getter
@Entity
@Table(name = "session_policies")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class SessionPolicy {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(nullable = false, length = 200)
  private String name;

  @Column
  private String description;

  @Column(name = "session_policy_order", nullable = false)
  private int orderValue;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, length = 32)
  private PolicyStatus status = PolicyStatus.ACTIVE;

  @Column(name = "is_default", nullable = false)
  private boolean defaultPolicy = false;

  @Column(name = "created_at", nullable = false)
  private Instant createdAt;

  @Column(name = "created_by", nullable = false)
  private Long createdBy;

  @Column(name = "updated_at", nullable = false)
  private Instant updatedAt;

  @Column(name = "updated_by", nullable = false)
  private Long updatedBy;

  @OneToMany(mappedBy = "policy", cascade = CascadeType.ALL, orphanRemoval = true,
      fetch = FetchType.LAZY)
  private final Set<SessionPolicyScope> scopes = new LinkedHashSet<>();

  @OneToMany(mappedBy = "policy", cascade = CascadeType.ALL, orphanRemoval = true,
      fetch = FetchType.LAZY)
  private final List<SessionPolicyRule> rules = new ArrayList<>();

  private SessionPolicy(String name, String description, int orderValue, PolicyStatus status,
      boolean defaultPolicy, Instant createdAt, Long actor) {
    this.name = name;
    this.description = description;
    this.orderValue = orderValue;
    this.status = status == null ? PolicyStatus.ACTIVE : status;
    this.defaultPolicy = defaultPolicy;
    this.createdAt = createdAt;
    this.createdBy = actor;
    this.updatedAt = createdAt;
    this.updatedBy = actor;
  }

  public static SessionPolicy create(String name, String description, int orderValue,
      PolicyStatus status, boolean defaultPolicy, Instant createdAt, Long actor) {
    return new SessionPolicy(name, description, orderValue, status, defaultPolicy, createdAt,
        actor);
  }

  public void update(String name, String description, int orderValue, PolicyStatus status,
      boolean defaultPolicy, Instant updatedAt, Long actor) {
    this.name = name;
    this.description = description;
    this.orderValue = orderValue;
    this.status = status == null ? PolicyStatus.ACTIVE : status;
    this.defaultPolicy = defaultPolicy;
    this.updatedAt = updatedAt;
    this.updatedBy = actor;
  }

  public void toggleStatus(Instant timestamp, Long actor) {
    boolean wasActive = status == PolicyStatus.ACTIVE;
    this.status = wasActive ? PolicyStatus.INACTIVE : PolicyStatus.ACTIVE;
    this.updatedAt = timestamp;
    this.updatedBy = actor;
    if (!status.isActive()) {
      rules.forEach(rule -> rule.syncStatusWithPolicy(status, timestamp, actor));
    }
  }

  public void replaceAssignments(List<SessionPolicyScope> newAssignments) {
    scopes.stream()
        .filter(SessionPolicyScope::isPolicyScope)
        .forEach(SessionPolicyScope::detach);
    scopes.removeIf(SessionPolicyScope::isPolicyScope);
    if (newAssignments != null) {
      newAssignments.forEach(this::addAssignment);
    }
  }

  public void addAssignment(SessionPolicyScope assignment) {
    if (assignment == null) {
      return;
    }
    assignment.attachToPolicy(this);
    scopes.add(assignment);
  }

  public void replaceRules(List<SessionPolicyRule> newRules) {
    rules.forEach(SessionPolicyRule::detach);
    rules.clear();
    if (newRules != null) {
      newRules.forEach(this::addRule);
    }
    sortRules();
  }

  public void addRule(SessionPolicyRule rule) {
    if (rule == null) {
      return;
    }
    rule.attachTo(this);
    rules.add(rule);
    sortRules();
  }

  private void sortRules() {
    rules.sort(Comparator.comparingInt(SessionPolicyRule::order)
        .thenComparing(rule -> rule.getId() == null ? 0L : rule.getId()));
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

  public String description() {
    return description;
  }

  public PolicyStatus status() {
    return status;
  }

  public boolean defaultPolicy() {
    return defaultPolicy;
  }

  public Instant createdAt() {
    return createdAt;
  }

  public Instant updatedAt() {
    return updatedAt;
  }

  public boolean isActive() {
    return status != null && status.isActive();
  }

  public List<SessionPolicyScope> assignments() {
    return scopes.stream()
        .filter(SessionPolicyScope::isPolicyScope)
        .toList();
  }

  public List<SessionPolicyRule> rules() {
    return Collections.unmodifiableList(new ArrayList<>(rules));
  }
}

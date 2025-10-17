package multitenant.security.policy.domain;

public enum PolicyStatus {
  ACTIVE,
  INACTIVE;

  public boolean isActive() {
    return this == ACTIVE;
  }
}

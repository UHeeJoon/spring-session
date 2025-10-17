package multitenant.security.policy.infrastructure.jpa;

import java.util.List;
import java.util.Optional;
import multitenant.security.policy.domain.SessionPolicy;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
@Transactional(readOnly = true)
public class SessionPolicyRepository {

  private final SessionPolicyJpaRepository jpaRepository;

  public SessionPolicyRepository(SessionPolicyJpaRepository jpaRepository) {
    this.jpaRepository = jpaRepository;
  }

  public List<SessionPolicy> findAllActive() {
    return jpaRepository.findAllActive();
  }

  public List<SessionPolicy> findAll() {
    return jpaRepository.findAllWithRelations();
  }

  public Optional<SessionPolicy> findById(Long policyId) {
    return jpaRepository.findById(policyId);
  }

  public List<SessionPolicy> findActiveForTenant(String tenantId) {
    if (tenantId == null || tenantId.isBlank()) {
      return List.of();
    }
    return jpaRepository.findActiveForTenant(tenantId.trim());
  }
}

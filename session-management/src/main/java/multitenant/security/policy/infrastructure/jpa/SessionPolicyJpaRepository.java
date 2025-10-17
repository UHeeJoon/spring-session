package multitenant.security.policy.infrastructure.jpa;

import java.util.List;
import java.util.Optional;
import multitenant.security.policy.domain.SessionPolicy;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SessionPolicyJpaRepository extends JpaRepository<SessionPolicy, Long> {

  @EntityGraph(attributePaths = {"assignments", "rules", "rules.exclusions"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.assignments a
      left join fetch p.rules r
      left join fetch r.exclusions e
      where p.status = multitenant.security.policy.domain.PolicyStatus.ACTIVE
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findAllActive();

  @EntityGraph(attributePaths = {"assignments", "rules", "rules.exclusions"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.assignments a
      left join fetch p.rules r
      left join fetch r.exclusions e
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findAllWithRelations();

  @EntityGraph(attributePaths = {"assignments", "rules", "rules.exclusions"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.assignments a
      left join fetch p.rules r
      left join fetch r.exclusions e
      where p.status = multitenant.security.policy.domain.PolicyStatus.ACTIVE
        and exists (
          select 1 from SessionPolicyAssignment sa
          where sa.policy = p
            and sa.scopeType = multitenant.security.policy.domain.PolicyScopeType.TENANT
            and lower(sa.scopeValue) = lower(:tenantId)
            and sa.excluded = false
        )
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findActiveForTenant(@Param("tenantId") String tenantId);

  @Override
  @EntityGraph(attributePaths = {"assignments", "rules", "rules.exclusions"})
  Optional<SessionPolicy> findById(Long id);
}

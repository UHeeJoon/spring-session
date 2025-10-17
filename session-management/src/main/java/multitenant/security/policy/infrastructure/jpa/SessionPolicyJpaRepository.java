package multitenant.security.policy.infrastructure.jpa;

import java.util.List;
import java.util.Optional;
import multitenant.security.policy.domain.SessionPolicy;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface SessionPolicyJpaRepository extends JpaRepository<SessionPolicy, Long> {

  @EntityGraph(attributePaths = {"scopes", "rules", "rules.scopes"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.scopes s
      left join fetch p.rules r
      left join fetch r.scopes rs
      where p.status = multitenant.security.policy.domain.PolicyStatus.ACTIVE
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findAllActive();

  @EntityGraph(attributePaths = {"scopes", "rules", "rules.scopes"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.scopes s
      left join fetch p.rules r
      left join fetch r.scopes rs
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findAllWithRelations();

  @EntityGraph(attributePaths = {"scopes", "rules", "rules.scopes"})
  @Query("""
      select distinct p from SessionPolicy p
      left join fetch p.scopes s
      left join fetch p.rules r
      left join fetch r.scopes rs
      where p.status = multitenant.security.policy.domain.PolicyStatus.ACTIVE
        and exists (
          select 1 from SessionPolicyScope sa
          where sa.policy = p
            and sa.scopeType = multitenant.security.policy.domain.PolicyScopeType.TENANT
            and lower(sa.scopeValue) = lower(:tenantId)
            and sa.scopeRole = multitenant.security.policy.domain.PolicyScopeRole.INCLUDE
        )
      order by p.orderValue asc, p.id asc
      """)
  List<SessionPolicy> findActiveForTenant(@Param("tenantId") String tenantId);

  @Override
  @EntityGraph(attributePaths = {"scopes", "rules", "rules.scopes"})
  Optional<SessionPolicy> findById(Long id);
}

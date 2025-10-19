package multitenant.authentication.infrastructure;

import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.PolicyStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * 인증 정책 Repository
 *
 * @since Phase 3.2
 */
@Repository
public interface AuthenticationPolicyRepository extends JpaRepository<AuthenticationPolicy, Long> {

    /**
     * 정책명으로 조회
     */
    Optional<AuthenticationPolicy> findByName(String name);

    /**
     * 상태별 조회 (정책 순서대로 정렬)
     */
    List<AuthenticationPolicy> findByStatusOrderByPolicyOrderAsc(PolicyStatus status);

    /**
     * 활성화된 정책 조회 (정책 순서대로 정렬)
     */
    @Query("SELECT p FROM AuthenticationPolicy p WHERE p.status = 'ACTIVE' ORDER BY p.policyOrder ASC")
    List<AuthenticationPolicy> findActivePolicies();

    /**
     * 트리거 유형별 활성화된 정책 조회
     */
    List<AuthenticationPolicy> findByTriggerTypeAndStatusOrderByPolicyOrderAsc(
            AuthenticationTrigger triggerType,
            PolicyStatus status
    );

    /**
     * 정책 이름 중복 체크 (수정 시 자신 제외)
     */
    @Query("SELECT CASE WHEN COUNT(p) > 0 THEN true ELSE false END FROM AuthenticationPolicy p " +
           "WHERE p.name = :name AND p.id <> :excludeId")
    boolean existsByNameAndIdNot(@Param("name") String name, @Param("excludeId") Long excludeId);

    /**
     * 정책명 존재 여부 확인
     */
    boolean existsByName(String name);
}

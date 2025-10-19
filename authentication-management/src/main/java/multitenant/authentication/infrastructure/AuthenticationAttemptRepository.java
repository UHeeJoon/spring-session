package multitenant.authentication.infrastructure;

import multitenant.authentication.domain.AuthenticationAttempt;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

/**
 * 인증 시도 이력 Repository
 *
 * @since Phase 2
 */
@Repository
public interface AuthenticationAttemptRepository extends JpaRepository<AuthenticationAttempt, Long> {

    /**
     * 특정 사용자의 최근 인증 시도 조회
     */
    List<AuthenticationAttempt> findByTenantIdAndUserIdAndAttemptedAtAfterOrderByAttemptedAtDesc(
            String tenantId,
            String userId,
            Instant after
    );

    /**
     * 실패한 인증 시도만 조회
     */
    List<AuthenticationAttempt> findByTenantIdAndUserIdAndSuccessFalseAndAttemptedAtAfter(
            String tenantId,
            String userId,
            Instant after
    );
}

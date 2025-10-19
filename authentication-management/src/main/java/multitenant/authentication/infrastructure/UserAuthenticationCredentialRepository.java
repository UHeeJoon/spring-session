package multitenant.authentication.infrastructure;

import multitenant.authentication.domain.AuthenticationMethod;
import multitenant.authentication.domain.UserAuthenticationCredential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * 사용자 인증 정보 Repository
 *
 * @since Phase 2
 */
@Repository
public interface UserAuthenticationCredentialRepository extends JpaRepository<UserAuthenticationCredential, Long> {

    /**
     * 테넌트와 사용자의 모든 인증 정보 조회
     */
    List<UserAuthenticationCredential> findByTenantIdAndUserId(String tenantId, String userId);

    /**
     * 테넌트, 사용자, 인증 방법으로 조회
     */
    Optional<UserAuthenticationCredential> findByTenantIdAndUserIdAndMethod(
            String tenantId,
            String userId,
            AuthenticationMethod method
    );

    /**
     * 활성화된 인증 정보만 조회
     */
    List<UserAuthenticationCredential> findByTenantIdAndUserIdAndEnabledTrue(String tenantId, String userId);
}

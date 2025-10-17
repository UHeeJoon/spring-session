package multitenant.security.securitylevel.persistence;

import java.time.Instant;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import multitenant.security.securitylevel.domain.UserSecurityState;
import multitenant.security.securitylevel.domain.UserSecurityStateId;

public interface SecurityLevelStateRepository extends JpaRepository<UserSecurityState, UserSecurityStateId> {

  @Modifying
  @Query("delete from UserSecurityState s where s.expiresAt < :cutoff")
  int deleteExpired(@Param("cutoff") Instant cutoff);
}

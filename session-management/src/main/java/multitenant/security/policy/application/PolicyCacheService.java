package multitenant.security.policy.application;

import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.policy.domain.SessionPolicy;
import multitenant.security.policy.infrastructure.jpa.SessionPolicyRepository;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;

/**
 * 세션 정책 캐시 서비스.
 *
 * <p>정책 조회에 대한 캐싱을 담당하는 별도 서비스입니다.
 * SessionPolicyService에서 직접 캐싱을 하면 self-invocation 문제가 발생하므로
 * 캐싱 책임을 이 서비스로 분리했습니다.</p>
 *
 * <h3>Self-invocation 문제</h3>
 * <p>Spring AOP 프록시는 외부 호출에만 작동합니다. 같은 클래스 내부에서
 * {@code @Cacheable} 메서드를 호출하면 프록시를 거치지 않아 캐싱이 동작하지 않습니다.</p>
 *
 * <h3>해결 방법</h3>
 * <ul>
 *   <li>캐싱 로직을 별도 서비스로 분리 (현재 방식 - 권장)</li>
 *   <li>Self-injection: {@code @Lazy} + {@code ApplicationContext}</li>
 *   <li>{@code AopContext.currentProxy()} 사용</li>
 * </ul>
 *
 * @see SessionPolicyService
 * @since Phase 3
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PolicyCacheService {

  private final SessionPolicyRepository sessionPolicyRepository;

  /**
   * 모든 활성 정책을 캐시에서 조회합니다.
   *
   * <p>정책은 자주 변경되지 않으므로 5분간 캐싱합니다.
   * PolicyCacheEvictionPublisher를 통해 정책 변경 시 캐시가 무효화됩니다.</p>
   *
   * <p>캐시 키: {@code "all-active"}</p>
   * <p>캐시 이름: {@code "session-policies"}</p>
   *
   * @return 활성 정책 목록 (상태가 ACTIVE인 정책들)
   */
  @Cacheable(value = "session-policies", key = "'all-active'")
  public List<SessionPolicy> getAllActivePolicies() {
    log.debug("Cache MISS - Loading active policies from database");
    List<SessionPolicy> policies = sessionPolicyRepository.findAllActive();
    log.debug("Loaded {} active policies from database", policies.size());
    return policies;
  }
}

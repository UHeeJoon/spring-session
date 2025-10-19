package multitenant.authentication.application;

import lombok.RequiredArgsConstructor;
import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import multitenant.authentication.domain.PolicyStatus;
import multitenant.authentication.infrastructure.AuthenticationPolicyRepository;
import multitenant.security.securitylevel.SecurityLevel;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * 인증 정책 관리 서비스
 *
 * @since Phase 3.2
 */
@Service
@Transactional(readOnly = true)
@RequiredArgsConstructor
public class AuthenticationPolicyService {

    private final AuthenticationPolicyRepository policyRepository;

    /**
     * 모든 정책 조회
     */
    public List<AuthenticationPolicy> getAllPolicies() {
        return policyRepository.findAll();
    }

    /**
     * 정책 ID로 조회
     */
    public AuthenticationPolicy getPolicyById(Long policyId) {
        return policyRepository.findById(policyId)
                .orElseThrow(() -> new IllegalArgumentException("Policy not found: " + policyId));
    }

    /**
     * 활성화된 정책 조회 (우선순위대로)
     */
    public List<AuthenticationPolicy> getActivePolicies() {
        return policyRepository.findActivePolicies();
    }

    /**
     * 트리거별 활성 정책 조회
     */
    public List<AuthenticationPolicy> getActivePoliciesByTrigger(AuthenticationTrigger trigger) {
        return policyRepository.findByTriggerTypeAndStatusOrderByPolicyOrderAsc(trigger, PolicyStatus.ACTIVE);
    }

    /**
     * 새 정책 생성
     */
    @Transactional
    public AuthenticationPolicy createPolicy(
            String name,
            String description,
            Integer policyOrder,
            AuthenticationTrigger triggerType,
            SecurityLevel requiredSecurityLevel,
            String authenticationRequirements,
            Long actorId) {

        // 정책명 중복 체크
        if (policyRepository.existsByName(name)) {
            throw new IllegalArgumentException("Policy name already exists: " + name);
        }

        AuthenticationPolicy policy = AuthenticationPolicy.create(
                name,
                description,
                policyOrder,
                triggerType,
                requiredSecurityLevel,
                authenticationRequirements,
                actorId
        );

        return policyRepository.save(policy);
    }

    /**
     * 정책 수정
     */
    @Transactional
    public AuthenticationPolicy updatePolicy(
            Long policyId,
            String name,
            String description,
            Integer policyOrder,
            AuthenticationTrigger triggerType,
            SecurityLevel requiredSecurityLevel,
            String authenticationRequirements,
            Long actorId) {

        AuthenticationPolicy policy = getPolicyById(policyId);

        // 정책명 중복 체크 (자신 제외)
        if (!policy.getName().equals(name) && policyRepository.existsByName(name)) {
            throw new IllegalArgumentException("Policy name already exists: " + name);
        }

        policy.update(name, description, policyOrder, triggerType, requiredSecurityLevel, authenticationRequirements, actorId);

        return policyRepository.save(policy);
    }

    /**
     * 정책 삭제
     */
    @Transactional
    public void deletePolicy(Long policyId) {
        AuthenticationPolicy policy = getPolicyById(policyId);
        policyRepository.delete(policy);
    }

    /**
     * 정책 활성화
     */
    @Transactional
    public void activatePolicy(Long policyId) {
        AuthenticationPolicy policy = getPolicyById(policyId);
        policy.activate();
        policyRepository.save(policy);
    }

    /**
     * 정책 비활성화
     */
    @Transactional
    public void deactivatePolicy(Long policyId) {
        AuthenticationPolicy policy = getPolicyById(policyId);
        policy.deactivate();
        policyRepository.save(policy);
    }

    /**
     * 정책 순서 변경
     */
    @Transactional
    public void reorderPolicies(List<Long> policyIds) {
        for (int i = 0; i < policyIds.size(); i++) {
            Long policyId = policyIds.get(i);
            AuthenticationPolicy policy = getPolicyById(policyId);
            policy.update(
                    policy.getName(),
                    policy.getDescription(),
                    i, // new order
                    policy.getTriggerType(),
                    policy.getRequiredSecurityLevel(),
                    policy.getAuthenticationRequirements(),
                    policy.getUpdatedBy()
            );
            policyRepository.save(policy);
        }
    }
}

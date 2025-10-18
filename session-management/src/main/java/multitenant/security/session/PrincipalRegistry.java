package multitenant.security.session;

import java.util.Set;

/**
 * 세션 프린시펄 레지스트리 인터페이스.
 *
 * <p>테넌트별로 활성 프린시펄(사용자)을 추적하기 위한 인터페이스입니다.
 * 구현체는 InMemory 또는 Redis 기반일 수 있습니다.</p>
 *
 * @since Phase 2
 */
public interface PrincipalRegistry {

    /**
     * 테넌트에 프린시펄을 등록합니다.
     *
     * @param tenantId 테넌트 ID
     * @param principalKey 프린시펄 키 (예: "tenant1:alice")
     */
    void register(String tenantId, String principalKey);

    /**
     * 테넌트의 모든 프린시펄을 조회합니다.
     *
     * @param tenantId 테넌트 ID
     * @return 프린시펄 키 집합
     */
    Set<String> principalsForTenant(String tenantId);

    /**
     * 세션이 없으면 프린시펄 등록을 해제합니다.
     *
     * @param tenantId 테넌트 ID
     * @param principalKey 프린시펄 키
     * @param hasRemaining 남은 세션이 있는지 여부
     */
    void unregisterIfEmpty(String tenantId, String principalKey, boolean hasRemaining);
}

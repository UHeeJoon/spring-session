package multitenant.security.common;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

/**
 * 테넌트 접근 권한을 검증하는 컴포넌트.
 *
 * <p>멀티테넌트 환경에서 크로스 테넌트 공격을 방지하기 위해
 * 현재 인증된 사용자가 특정 테넌트의 리소스에 접근할 수 있는지 검증합니다.</p>
 *
 * <h3>사용 예시</h3>
 * <pre>
 * &#64;PreAuthorize("@tenantAccessChecker.canManageTenant(#tenantId)")
 * public void expireTenantSessions(String tenantId) { ... }
 * </pre>
 *
 * @since Phase 1
 */
@Slf4j
@Component("tenantAccessChecker")
public class TenantAccessChecker {

    /**
     * 현재 사용자가 지정된 테넌트를 관리할 수 있는지 확인합니다.
     *
     * <p>다음 조건 중 하나를 만족하면 true를 반환합니다:</p>
     * <ul>
     *   <li>현재 사용자의 tenantId가 요청된 tenantId와 동일</li>
     *   <li>현재 사용자가 SUPER_ADMIN 권한 보유</li>
     * </ul>
     *
     * @param tenantId 접근하려는 테넌트 ID
     * @return 접근 가능 여부
     */
    public boolean canManageTenant(String tenantId) {
        if (tenantId == null || tenantId.isBlank()) {
            log.warn("빈 tenantId로 권한 검증 시도");
            return false;
        }

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()) {
            log.warn("인증되지 않은 사용자의 테넌트 접근 시도: tenantId={}", tenantId);
            return false;
        }

        // SUPER_ADMIN 권한 확인
        boolean isSuperAdmin = authentication.getAuthorities().stream()
            .anyMatch(auth -> "ROLE_SUPER_ADMIN".equals(auth.getAuthority()));
        if (isSuperAdmin) {
            log.debug("SUPER_ADMIN 권한으로 테넌트 접근 허용: tenantId={}", tenantId);
            return true;
        }

        // TenantAware 인터페이스를 통한 테넌트 확인
        Object principal = authentication.getPrincipal();
        if (principal instanceof TenantAware tenantAware) {
            String userTenantId = tenantAware.getTenantId();
            boolean allowed = tenantId.equalsIgnoreCase(userTenantId);
            if (!allowed) {
                log.warn("크로스 테넌트 접근 차단: user={}, userTenant={}, requestedTenant={}",
                    authentication.getName(), userTenantId, tenantId);
            }
            return allowed;
        }

        log.warn("TenantAware가 아닌 Principal로 테넌트 접근 시도: principal={}, tenantId={}",
            principal.getClass().getSimpleName(), tenantId);
        return false;
    }

    /**
     * 현재 사용자가 특정 그룹을 관리할 수 있는지 확인합니다.
     *
     * @param tenantId 테넌트 ID
     * @param groupId 그룹 ID
     * @return 접근 가능 여부
     */
    public boolean canManageGroup(String tenantId, String groupId) {
        // 먼저 테넌트 접근 권한 확인
        if (!canManageTenant(tenantId)) {
            return false;
        }

        // 추가 그룹별 권한 확인 (현재는 테넌트 권한만으로 충분)
        // 향후 세밀한 권한 제어가 필요하면 여기서 구현
        return true;
    }

    /**
     * 현재 사용자가 특정 사용자를 관리할 수 있는지 확인합니다.
     *
     * @param tenantId 테넌트 ID
     * @param userId 사용자 ID
     * @return 접근 가능 여부
     */
    public boolean canManageUser(String tenantId, String userId) {
        // 먼저 테넌트 접근 권한 확인
        if (!canManageTenant(tenantId)) {
            return false;
        }

        // 자기 자신은 관리할 수 없도록 제한 (선택사항)
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && userId.equalsIgnoreCase(authentication.getName())) {
            log.warn("자기 자신의 세션 관리 시도 차단: userId={}", userId);
            return false;
        }

        return true;
    }
}

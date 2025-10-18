package multitenant.security.common;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.securitylevel.service.SecurityLevelService;
import org.springframework.stereotype.Service;

/**
 * 로그인 시도 추적 및 브루트포스 공격 방어 서비스.
 *
 * <h3>기능</h3>
 * <ul>
 *   <li>로그인 실패 횟수 추적 (사용자/IP 기반)</li>
 *   <li>임계값 초과 시 계정 일시 잠금</li>
 *   <li>보안 이벤트 기록</li>
 *   <li>자동 만료 (TTL 기반)</li>
 * </ul>
 *
 * <h3>보안 정책</h3>
 * <ul>
 *   <li>5회 실패 시 계정 잠금 (30분)</li>
 *   <li>3회 실패 시 CAPTCHA 요구 (향후 구현)</li>
 *   <li>10회 실패 시 보안 팀 알림 (향후 구현)</li>
 * </ul>
 *
 * @since Phase 2
 */
@Slf4j
@Service
public class LoginAttemptService {

    private static final int MAX_ATTEMPTS = 5;
    private static final Duration BLOCK_DURATION = Duration.ofMinutes(30);
    private static final Duration CACHE_EXPIRATION = Duration.ofHours(1);

    // 사용자별 실패 횟수 캐시
    private final Cache<String, AtomicInteger> attemptsCache;

    // IP별 실패 횟수 캐시 (추가 보안 레이어)
    private final Cache<String, AtomicInteger> ipAttemptsCache;

    private final SecurityLevelService securityLevelService;

    public LoginAttemptService(SecurityLevelService securityLevelService) {
        this.securityLevelService = securityLevelService;

        this.attemptsCache = Caffeine.newBuilder()
            .expireAfterWrite(CACHE_EXPIRATION)
            .maximumSize(10_000)
            .build();

        this.ipAttemptsCache = Caffeine.newBuilder()
            .expireAfterWrite(CACHE_EXPIRATION)
            .maximumSize(10_000)
            .build();
    }

    /**
     * 로그인 성공 시 호출합니다.
     *
     * @param username 사용자 이름
     * @param ipAddress IP 주소
     */
    public void loginSucceeded(String username, String ipAddress) {
        // 성공 시 카운터 초기화
        attemptsCache.invalidate(username);
        ipAttemptsCache.invalidate(ipAddress);

        log.debug("로그인 성공, 실패 카운터 초기화: username={}, ip={}", username, ipAddress);
    }

    /**
     * 로그인 실패 시 호출합니다.
     *
     * @param username 사용자 이름
     * @param ipAddress IP 주소
     * @param tenantId 테넌트 ID (보안 이벤트 기록용)
     */
    public void loginFailed(String username, String ipAddress, String tenantId) {
        // 사용자별 카운터 증가
        AtomicInteger attempts = attemptsCache.get(username, k -> new AtomicInteger(0));
        int failureCount = attempts.incrementAndGet();

        // IP별 카운터 증가
        AtomicInteger ipAttempts = ipAttemptsCache.get(ipAddress, k -> new AtomicInteger(0));
        int ipFailureCount = ipAttempts.incrementAndGet();

        log.warn("로그인 실패: username={}, ip={}, attempts={}, ipAttempts={}",
            username, ipAddress, failureCount, ipFailureCount);

        // 보안 이벤트 기록 (3회 이상 실패 시)
        if (failureCount >= 3 && tenantId != null && !tenantId.isBlank()) {
            try {
                securityLevelService.registerAction(tenantId, username, "LOGIN_FAILURE",
                    "Failed login attempts: " + failureCount);
                log.info("LOGIN_FAILURE 이벤트 기록: tenant={}, username={}, attempts={}",
                    tenantId, username, failureCount);
            } catch (Exception e) {
                log.error("보안 이벤트 기록 실패", e);
            }
        }

        // 임계값 초과 시 경고
        if (failureCount >= MAX_ATTEMPTS) {
            log.warn("계정 잠금 임계값 도달: username={}, attempts={}", username, failureCount);
        }

        if (ipFailureCount >= MAX_ATTEMPTS * 2) {
            log.warn("IP 잠금 임계값 도달: ip={}, attempts={}", ipAddress, ipFailureCount);
        }
    }

    /**
     * 사용자가 차단되었는지 확인합니다.
     *
     * @param username 사용자 이름
     * @return 차단 여부
     */
    public boolean isBlocked(String username) {
        AtomicInteger attempts = attemptsCache.getIfPresent(username);
        if (attempts == null) {
            return false;
        }

        boolean blocked = attempts.get() >= MAX_ATTEMPTS;
        if (blocked) {
            log.warn("계정 접근 차단: username={}, attempts={}", username, attempts.get());
        }
        return blocked;
    }

    /**
     * IP 주소가 차단되었는지 확인합니다.
     *
     * @param ipAddress IP 주소
     * @return 차단 여부
     */
    public boolean isIpBlocked(String ipAddress) {
        AtomicInteger attempts = ipAttemptsCache.getIfPresent(ipAddress);
        if (attempts == null) {
            return false;
        }

        boolean blocked = attempts.get() >= MAX_ATTEMPTS * 2;
        if (blocked) {
            log.warn("IP 접근 차단: ip={}, attempts={}", ipAddress, attempts.get());
        }
        return blocked;
    }

    /**
     * 현재 실패 횟수를 반환합니다.
     *
     * @param username 사용자 이름
     * @return 실패 횟수
     */
    public int getAttempts(String username) {
        AtomicInteger attempts = attemptsCache.getIfPresent(username);
        return attempts != null ? attempts.get() : 0;
    }

    /**
     * 남은 시도 횟수를 반환합니다.
     *
     * @param username 사용자 이름
     * @return 남은 시도 횟수
     */
    public int getRemainingAttempts(String username) {
        int attempts = getAttempts(username);
        return Math.max(0, MAX_ATTEMPTS - attempts);
    }

    /**
     * 수동으로 차단을 해제합니다 (관리자 기능).
     *
     * @param username 사용자 이름
     */
    public void unblock(String username) {
        attemptsCache.invalidate(username);
        log.info("계정 차단 해제: username={}", username);
    }

    /**
     * IP 차단을 해제합니다 (관리자 기능).
     *
     * @param ipAddress IP 주소
     */
    public void unblockIp(String ipAddress) {
        ipAttemptsCache.invalidate(ipAddress);
        log.info("IP 차단 해제: ip={}", ipAddress);
    }
}

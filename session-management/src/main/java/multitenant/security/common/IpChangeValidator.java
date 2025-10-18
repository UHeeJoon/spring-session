package multitenant.security.common;

import inet.ipaddr.IPAddress;
import inet.ipaddr.IPAddressString;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import multitenant.security.config.SecurityProperties;
import multitenant.security.config.SecurityProperties.IpChangeDetectionConfig;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Component;

/**
 * IP 변경 감지 및 검증을 담당하는 컴포넌트.
 *
 * <p>세션 하이재킹을 방지하기 위해 IP 변경을 감지하고 설정에 따라 처리합니다:</p>
 * <ul>
 *   <li>신뢰할 수 있는 IP 대역 내 변경은 허용</li>
 *   <li>로그인 직후 유예 기간 내 변경은 허용</li>
 *   <li>그 외 변경은 차단 또는 재인증 요구</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class IpChangeValidator {

  public final SecurityProperties securityProperties;
  private final Clock clock;

  private static final String LOGIN_TIME_ATTR = "session:loginTime";

  /**
   * IP 변경을 검증하고 필요시 예외를 던집니다.
   *
   * @param session 현재 세션
   * @param sessionIp 세션에 저장된 IP
   * @param currentIp 현재 요청의 IP
   * @param tenantId 테넌트 ID
   * @param userId 사용자 ID
   * @throws AccessDeniedException IP 변경이 차단된 경우
   * @return IP 변경이 감지되었는지 여부
   */
  public boolean validateIpChange(HttpSession session, String sessionIp, String currentIp,
      String tenantId, String userId) {

    IpChangeDetectionConfig config = securityProperties.ipChangeDetection();

    // IP 변경 감지 비활성화된 경우
    if (!config.enabled()) {
      return false;
    }

    // IP가 동일하거나 세션 IP가 없으면 정상
    if (sessionIp == null || sessionIp.equals(currentIp)) {
      return false;
    }

    // IP 변경 감지됨
    log.info("IP address change detected: tenant={}, userId={}, sessionIp={}, currentIp={}",
        tenantId, userId, sessionIp, currentIp);

    // 1. 로그인 직후 유예 기간 확인
    if (isWithinGracePeriod(session, config.gracePeriodAfterLogin())) {
      log.info("IP change allowed within grace period: tenant={}, userId={}", tenantId, userId);
      return true;
    }

    // 2. 신뢰할 수 있는 IP 대역 확인
    if (isTrustedIpRange(sessionIp, currentIp, config.trustedCidrs())) {
      log.info("IP change allowed within trusted CIDR: tenant={}, userId={}", tenantId, userId);
      return true;
    }

    // 3. 정책에 따라 차단 또는 재인증 요구
    if (config.blockOnChange()) {
      log.warn("IP change blocked, invalidating session: tenant={}, userId={}", tenantId, userId);
      throw new AccessDeniedException("Session invalidated due to IP address change from "
          + sessionIp + " to " + currentIp);
    }

    // 재인증 요구는 호출자(Filter)가 처리
    return true;
  }

  /**
   * 로그인 직후 유예 기간 내인지 확인합니다.
   */
  private boolean isWithinGracePeriod(HttpSession session, Duration gracePeriod) {
    if (gracePeriod.isZero()) {
      return false;
    }

    Long loginTime = (Long) session.getAttribute(LOGIN_TIME_ATTR);
    if (loginTime == null) {
      return false;
    }

    long elapsed = clock.millis() - loginTime;
    return elapsed < gracePeriod.toMillis();
  }

  /**
   * 두 IP가 모두 신뢰할 수 있는 IP 대역에 속하는지 확인합니다.
   */
  private boolean isTrustedIpRange(String sessionIp, String currentIp, List<String> trustedCidrs) {
    if (trustedCidrs == null || trustedCidrs.isEmpty()) {
      return false;
    }

    try {
      IPAddress sessionAddr = new IPAddressString(sessionIp).toAddress();
      IPAddress currentAddr = new IPAddressString(currentIp).toAddress();

      for (String cidr : trustedCidrs) {
        IPAddress network = new IPAddressString(cidr).toAddress();
        if (network.contains(sessionAddr) && network.contains(currentAddr)) {
          return true;
        }
      }
    } catch (Exception e) {
      log.warn("Failed to parse IP address or CIDR: sessionIp={}, currentIp={}, error={}",
          sessionIp, currentIp, e.getMessage());
    }

    return false;
  }

  /**
   * 로그인 시점을 기록합니다. (AuthenticationSuccessHandler에서 호출)
   */
  public void markLoginTime(HttpSession session) {
    session.setAttribute(LOGIN_TIME_ATTR, clock.millis());
  }
}

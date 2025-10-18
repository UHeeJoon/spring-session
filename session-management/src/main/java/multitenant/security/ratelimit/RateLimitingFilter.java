package multitenant.security.ratelimit;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.distributed.proxy.ProxyManager;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.function.Supplier;

/**
 * Rate Limiting 필터 - Bucket4j를 사용하여 API 호출 빈도를 제한합니다.
 *
 * <h3>보호 대상</h3>
 * <ul>
 *   <li>로그인 엔드포인트: 10 req/min per IP (무차별 대입 공격 방어)</li>
 *   <li>API 엔드포인트: 100 req/min per user (남용 방지)</li>
 *   <li>관리자 API: 50 req/min per user (고비용 작업 제한)</li>
 * </ul>
 *
 * <h3>Rate Limit 정책</h3>
 * <pre>
 * [클라이언트 요청]
 *    ↓
 * [버킷에서 토큰 소비 시도]
 *    ↓ 토큰 있음
 * [요청 허용] → 다음 필터로
 *    ↓ 토큰 없음
 * [429 Too Many Requests] + Retry-After 헤더
 * </pre>
 *
 * @since Phase 3
 */
@Slf4j
//@Component  // TODO: Redis 연결 안정화 후 활성화
@RequiredArgsConstructor
public class RateLimitingFilter extends OncePerRequestFilter {

    private final ProxyManager<String> proxyManager;

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                     @NonNull HttpServletResponse response,
                                     @NonNull FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        String key = "rate-limit:" + resolveRateLimitKey(request, path);
        BucketConfiguration config = getBucketConfiguration(path);

        // Bucket4j 분산 버킷 가져오기 (Redis 백엔드)
        Bucket bucket = proxyManager.builder().build(key, () -> config);

        if (bucket.tryConsume(1)) {
            // 토큰 소비 성공 - 요청 허용
            filterChain.doFilter(request, response);
        } else {
            // Rate limit 초과
            long waitTime = bucket.estimateAbilityToConsume(1).getNanosToWaitForRefill() / 1_000_000_000;
            log.warn("Rate limit exceeded: key={}, path={}, retryAfter={}s", key, path, waitTime);

            response.setStatus(429);  // HTTP 429 Too Many Requests
            response.setHeader("Retry-After", String.valueOf(waitTime));
            response.setContentType("application/json");
            response.getWriter().write(String.format(
                    "{\"error\":\"Too Many Requests\",\"message\":\"Rate limit exceeded. Retry after %d seconds.\"}",
                    waitTime
            ));
        }
    }

    /**
     * Rate Limit 키를 결정합니다.
     *
     * @param request HTTP 요청
     * @param path 요청 경로
     * @return Rate Limit 키 (IP 주소 또는 사용자명)
     */
    private String resolveRateLimitKey(HttpServletRequest request, String path) {
        if (path.startsWith("/login") || path.startsWith("/api/public")) {
            // 로그인/공개 API: IP 주소 기반 제한
            return "ip:" + getClientIp(request);
        } else {
            // 인증된 API: 사용자 기반 제한
            String username = request.getRemoteUser();
            return username != null ? "user:" + username : "ip:" + getClientIp(request);
        }
    }

    /**
     * 경로별 Bucket 설정을 반환합니다.
     *
     * @param path 요청 경로
     * @return Bucket 설정
     */
    private BucketConfiguration getBucketConfiguration(String path) {
        if (path.startsWith("/login")) {
            // 로그인: 10 req/min (무차별 대입 공격 방어)
            return BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder()
                            .capacity(10)
                            .refillGreedy(10, Duration.ofMinutes(1))
                            .build())
                    .build();
        } else if (path.startsWith("/admin")) {
            // 관리자 API: 50 req/min (고비용 작업 제한)
            return BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder()
                            .capacity(50)
                            .refillGreedy(50, Duration.ofMinutes(1))
                            .build())
                    .build();
        } else {
            // 일반 API: 100 req/min
            return BucketConfiguration.builder()
                    .addLimit(Bandwidth.builder()
                            .capacity(100)
                            .refillGreedy(100, Duration.ofMinutes(1))
                            .build())
                    .build();
        }
    }

    /**
     * 클라이언트 IP 주소를 추출합니다.
     *
     * <p>X-Forwarded-For 헤더를 우선적으로 확인하여 프록시 뒤의 실제 IP를 가져옵니다.</p>
     *
     * @param request HTTP 요청
     * @return 클라이언트 IP 주소
     */
    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        // 정적 리소스는 Rate Limiting 제외
        return path.startsWith("/css") || path.startsWith("/js") || path.startsWith("/images");
    }
}

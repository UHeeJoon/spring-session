package multitenant.security.session;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Session Repository 및 CircuitBreaker 상태를 모니터링하는 API
 */
@RestController
@RequestMapping("/admin/session")
@RequiredArgsConstructor
public class SessionHealthController {

    private final CircuitBreakerRegistry circuitBreakerRegistry;
    private final ResilientSessionRepository resilientSessionRepository;

    /**
     * CircuitBreaker 상태 확인
     */
    @GetMapping("/circuit-breaker/status")
    public ResponseEntity<Map<String, Object>> getCircuitBreakerStatus() {
        CircuitBreaker circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");

        Map<String, Object> status = Map.of(
            "state", circuitBreaker.getState().toString(),
            "currentRepository", resilientSessionRepository.getCurrentRepository(),
            "metrics", Map.of(
                "failureRate", circuitBreaker.getMetrics().getFailureRate(),
                "numberOfSuccessfulCalls", circuitBreaker.getMetrics().getNumberOfSuccessfulCalls(),
                "numberOfFailedCalls", circuitBreaker.getMetrics().getNumberOfFailedCalls(),
                "numberOfNotPermittedCalls", circuitBreaker.getMetrics().getNumberOfNotPermittedCalls()
            )
        );

        return ResponseEntity.ok(status);
    }

    /**
     * 현재 사용 중인 Session Repository 확인
     */
    @GetMapping("/repository/current")
    public ResponseEntity<Map<String, String>> getCurrentRepository() {
        return ResponseEntity.ok(Map.of(
            "currentRepository", resilientSessionRepository.getCurrentRepository(),
            "circuitBreakerState", resilientSessionRepository.getCircuitBreakerState().toString()
        ));
    }

    /**
     * CircuitBreaker를 수동으로 OPEN 상태로 전환 (테스트용)
     */
    @GetMapping("/circuit-breaker/open")
    public ResponseEntity<String> openCircuitBreaker() {
        CircuitBreaker circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");
        circuitBreaker.transitionToOpenState();
        return ResponseEntity.ok("Circuit Breaker opened manually. Sessions will now use JDBC fallback.");
    }

    /**
     * CircuitBreaker를 수동으로 CLOSED 상태로 전환 (테스트용)
     */
    @GetMapping("/circuit-breaker/close")
    public ResponseEntity<String> closeCircuitBreaker() {
        CircuitBreaker circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");
        circuitBreaker.transitionToClosedState();
        return ResponseEntity.ok("Circuit Breaker closed manually. Sessions will now use Redis.");
    }

    /**
     * CircuitBreaker를 수동으로 HALF_OPEN 상태로 전환 (테스트용)
     */
    @GetMapping("/circuit-breaker/half-open")
    public ResponseEntity<String> halfOpenCircuitBreaker() {
        CircuitBreaker circuitBreaker = circuitBreakerRegistry.circuitBreaker("redisSession");
        circuitBreaker.transitionToHalfOpenState();
        return ResponseEntity.ok("Circuit Breaker set to half-open. Testing Redis connection...");
    }
}

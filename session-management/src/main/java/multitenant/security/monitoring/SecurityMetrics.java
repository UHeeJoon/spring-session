package multitenant.security.monitoring;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * 보안 관련 메트릭을 수집하고 Prometheus에 노출하는 컴포넌트.
 *
 * <h3>수집 메트릭</h3>
 * <ul>
 *   <li>security.policy.evaluations: 정책 평가 횟수</li>
 *   <li>security.policy.evaluation.time: 정책 평가 시간</li>
 *   <li>security.policy.denied: 접근 거부 횟수</li>
 *   <li>security.events.registered: 보안 이벤트 등록 횟수</li>
 *   <li>security.events.duplicates: 중복 이벤트 무시 횟수</li>
 *   <li>security.ip.changes: IP 변경 감지 횟수</li>
 *   <li>security.reauth.required: 재인증 요구 횟수</li>
 *   <li>security.session.limit.exceeded: 세션 제한 초과 횟수</li>
 * </ul>
 */
@Component
@RequiredArgsConstructor
public class SecurityMetrics {

  private final MeterRegistry meterRegistry;

  private Counter policyEvaluations;
  private Timer policyEvaluationTime;
  private Counter policyDenied;
  private Counter securityEventsRegistered;
  private Counter securityEventsDuplicates;
  private Counter ipChanges;
  private Counter reauthRequired;
  private Counter sessionLimitExceeded;

  @PostConstruct
  public void initializeMetrics() {
    policyEvaluations = Counter.builder("security.policy.evaluations")
        .description("Number of policy evaluations")
        .tag("component", "session-policy")
        .register(meterRegistry);

    policyEvaluationTime = Timer.builder("security.policy.evaluation.time")
        .description("Time taken to evaluate policies")
        .tag("component", "session-policy")
        .register(meterRegistry);

    policyDenied = Counter.builder("security.policy.denied")
        .description("Number of access denials")
        .tag("component", "session-policy")
        .register(meterRegistry);

    securityEventsRegistered = Counter.builder("security.events.registered")
        .description("Number of security events registered")
        .tag("component", "security-level")
        .register(meterRegistry);

    securityEventsDuplicates = Counter.builder("security.events.duplicates")
        .description("Number of duplicate events ignored")
        .tag("component", "security-level")
        .register(meterRegistry);

    ipChanges = Counter.builder("security.ip.changes")
        .description("Number of IP address changes detected")
        .tag("component", "ip-validation")
        .register(meterRegistry);

    reauthRequired = Counter.builder("security.reauth.required")
        .description("Number of reauthentication requirements")
        .tag("component", "security-level")
        .register(meterRegistry);

    sessionLimitExceeded = Counter.builder("security.session.limit.exceeded")
        .description("Number of session limit exceedances")
        .tag("component", "session-management")
        .register(meterRegistry);
  }

  public void recordPolicyEvaluation() {
    policyEvaluations.increment();
  }

  public Timer.Sample startPolicyEvaluationTimer() {
    return Timer.start(meterRegistry);
  }

  public void recordPolicyEvaluationTime(Timer.Sample sample) {
    sample.stop(policyEvaluationTime);
  }

  public void recordPolicyDenied(String tenantId, String reason) {
    Counter.builder("security.policy.denied")
        .description("Number of access denials")
        .tag("component", "session-policy")
        .tag("tenant", tenantId != null ? tenantId : "unknown")
        .tag("reason", reason != null ? reason : "unknown")
        .register(meterRegistry)
        .increment();
  }

  public void recordSecurityEventRegistered(String eventType) {
    Counter.builder("security.events.registered")
        .description("Number of security events registered")
        .tag("component", "security-level")
        .tag("event_type", eventType)
        .register(meterRegistry)
        .increment();
  }

  public void recordSecurityEventDuplicate(String eventType) {
    Counter.builder("security.events.duplicates")
        .description("Number of duplicate events ignored")
        .tag("component", "security-level")
        .tag("event_type", eventType)
        .register(meterRegistry)
        .increment();
  }

  public void recordIpChange(String tenantId) {
    Counter.builder("security.ip.changes")
        .description("Number of IP address changes detected")
        .tag("component", "ip-validation")
        .tag("tenant", tenantId != null ? tenantId : "unknown")
        .register(meterRegistry)
        .increment();
  }

  public void recordReauthRequired(String tenantId, String reason) {
    Counter.builder("security.reauth.required")
        .description("Number of reauthentication requirements")
        .tag("component", "security-level")
        .tag("tenant", tenantId != null ? tenantId : "unknown")
        .tag("reason", reason != null ? reason : "unknown")
        .register(meterRegistry)
        .increment();
  }

  public void recordSessionLimitExceeded(String tenantId) {
    Counter.builder("security.session.limit.exceeded")
        .description("Number of session limit exceedances")
        .tag("component", "session-management")
        .tag("tenant", tenantId != null ? tenantId : "unknown")
        .register(meterRegistry)
        .increment();
  }
}

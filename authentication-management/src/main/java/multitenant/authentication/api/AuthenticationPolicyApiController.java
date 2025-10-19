package multitenant.authentication.api;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import multitenant.authentication.api.dto.AuthenticationPolicyRequest;
import multitenant.authentication.api.dto.AuthenticationPolicyResponse;
import multitenant.authentication.application.AuthenticationPolicyService;
import multitenant.authentication.domain.AuthenticationPolicy;
import multitenant.authentication.domain.AuthenticationTrigger;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * 인증 정책 REST API Controller
 *
 * @since Phase 3.2
 */
@RestController
@RequestMapping("/api/authentication-policies")
@RequiredArgsConstructor
public class AuthenticationPolicyApiController {

    private final AuthenticationPolicyService policyService;

    /**
     * 모든 정책 조회
     *
     * GET /api/authentication-policies
     */
    @GetMapping
    public ResponseEntity<List<AuthenticationPolicyResponse>> getAllPolicies() {
        List<AuthenticationPolicy> policies = policyService.getAllPolicies();
        List<AuthenticationPolicyResponse> responses = policies.stream()
                .map(AuthenticationPolicyResponse::from)
                .collect(Collectors.toList());
        return ResponseEntity.ok(responses);
    }

    /**
     * 정책 ID로 조회
     *
     * GET /api/authentication-policies/{id}
     */
    @GetMapping("/{id}")
    public ResponseEntity<AuthenticationPolicyResponse> getPolicyById(@PathVariable Long id) {
        AuthenticationPolicy policy = policyService.getPolicyById(id);
        return ResponseEntity.ok(AuthenticationPolicyResponse.from(policy));
    }

    /**
     * 활성화된 정책 조회
     *
     * GET /api/authentication-policies/active
     */
    @GetMapping("/active")
    public ResponseEntity<List<AuthenticationPolicyResponse>> getActivePolicies() {
        List<AuthenticationPolicy> policies = policyService.getActivePolicies();
        List<AuthenticationPolicyResponse> responses = policies.stream()
                .map(AuthenticationPolicyResponse::from)
                .collect(Collectors.toList());
        return ResponseEntity.ok(responses);
    }

    /**
     * 트리거별 활성 정책 조회
     *
     * GET /api/authentication-policies/active/trigger/{triggerType}
     */
    @GetMapping("/active/trigger/{triggerType}")
    public ResponseEntity<List<AuthenticationPolicyResponse>> getActivePoliciesByTrigger(
            @PathVariable AuthenticationTrigger triggerType
    ) {
        List<AuthenticationPolicy> policies = policyService.getActivePoliciesByTrigger(triggerType);
        List<AuthenticationPolicyResponse> responses = policies.stream()
                .map(AuthenticationPolicyResponse::from)
                .collect(Collectors.toList());
        return ResponseEntity.ok(responses);
    }

    /**
     * 새 정책 생성
     *
     * POST /api/authentication-policies
     */
    @PostMapping
    public ResponseEntity<AuthenticationPolicyResponse> createPolicy(
            @Valid @RequestBody AuthenticationPolicyRequest request
    ) {
        AuthenticationPolicy policy = policyService.createPolicy(
                request.name(),
                request.description(),
                request.policyOrder(),
                request.triggerType(),
                request.requiredSecurityLevel(),
                request.authenticationRequirements(),
                request.actorId()
        );

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(AuthenticationPolicyResponse.from(policy));
    }

    /**
     * 정책 수정
     *
     * PUT /api/authentication-policies/{id}
     */
    @PutMapping("/{id}")
    public ResponseEntity<AuthenticationPolicyResponse> updatePolicy(
            @PathVariable Long id,
            @Valid @RequestBody AuthenticationPolicyRequest request
    ) {
        AuthenticationPolicy policy = policyService.updatePolicy(
                id,
                request.name(),
                request.description(),
                request.policyOrder(),
                request.triggerType(),
                request.requiredSecurityLevel(),
                request.authenticationRequirements(),
                request.actorId()
        );

        return ResponseEntity.ok(AuthenticationPolicyResponse.from(policy));
    }

    /**
     * 정책 삭제
     *
     * DELETE /api/authentication-policies/{id}
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, String>> deletePolicy(@PathVariable Long id) {
        policyService.deletePolicy(id);
        return ResponseEntity.ok(Map.of("message", "Policy deleted successfully"));
    }

    /**
     * 정책 활성화
     *
     * POST /api/authentication-policies/{id}/activate
     */
    @PostMapping("/{id}/activate")
    public ResponseEntity<Map<String, String>> activatePolicy(@PathVariable Long id) {
        policyService.activatePolicy(id);
        return ResponseEntity.ok(Map.of("message", "Policy activated successfully"));
    }

    /**
     * 정책 비활성화
     *
     * POST /api/authentication-policies/{id}/deactivate
     */
    @PostMapping("/{id}/deactivate")
    public ResponseEntity<Map<String, String>> deactivatePolicy(@PathVariable Long id) {
        policyService.deactivatePolicy(id);
        return ResponseEntity.ok(Map.of("message", "Policy deactivated successfully"));
    }

    /**
     * 정책 순서 재정렬
     *
     * PUT /api/authentication-policies/reorder
     */
    @PutMapping("/reorder")
    public ResponseEntity<Map<String, String>> reorderPolicies(
            @RequestBody List<Long> policyIds
    ) {
        policyService.reorderPolicies(policyIds);
        return ResponseEntity.ok(Map.of("message", "Policies reordered successfully"));
    }
}

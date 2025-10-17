package multitenant.security.sessionlimit.api.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;

public record TenantSessionLimitRequest(
    @Schema(description = "동시 허용 세션 수 (0은 무제한)", example = "5", defaultValue = "0")
    @Min(0) @Max(1000) Integer maxSessions,

    @Schema(description = "허용 유휴 시간(초)", example = "1800", defaultValue = "0")
    @Min(0) @Max(86400) Integer maxIdleSeconds,

    @Schema(description = "세션 최대 수명(초)", example = "7200", defaultValue = "0")
    @Min(0) @Max(172800) Integer maxDurationSeconds
) {
}

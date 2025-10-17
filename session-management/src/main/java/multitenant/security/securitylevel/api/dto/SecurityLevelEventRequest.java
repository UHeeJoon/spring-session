package multitenant.security.securitylevel.api.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record SecurityLevelEventRequest(
    @Schema(description = "테넌트 ID", example = "tenant1")
    @NotBlank @Size(max = 128) String tenantId,

    @Schema(description = "사용자 ID", example = "alice")
    @NotBlank @Size(max = 128) String userId,

    @Schema(description = "이벤트 유형", example = "LOGIN_FAILURE")
    @NotBlank @Pattern(regexp = "^[A-Z0-9_]+$", message = "이벤트 유형은 대문자와 언더스코어만 사용할 수 있습니다.")
    @Size(max = 64) String actionType,

    @Schema(description = "이벤트 상세 설명", example = "로그인 실패 3회 발생")
    @Size(max = 400) String detail
) {
}

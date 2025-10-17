package multitenant.security.policy.api.dto;

import com.fasterxml.jackson.annotation.JsonFormat;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;
import multitenant.security.policy.web.dto.PolicyTestForm;
import org.springframework.util.StringUtils;

public record PolicyEvaluationRequest(
    @Schema(description = "테넌트 ID", example = "tenant1")
    @NotBlank String tenantId,

    @Schema(description = "사용자 ID", example = "alice")
    @NotBlank String userId,

    @Schema(description = "세션이 속한 그룹 목록", example = "[\"engineering\", \"korea\"]")
    @Size(max = 50) List<String> groupIds,

    @Schema(description = "요청 IP 주소", example = "192.168.0.10")
    @Pattern(regexp = "^$|^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$", message = "IPv4 주소 형식이어야 합니다.")
    String clientIp,

    @Schema(description = "국가 코드", example = "KR")
    @Pattern(regexp = "^$|^[A-Za-z]{2}$", message = "국가 코드는 ISO 3166-1 alpha-2 형식이어야 합니다.")
    String countryCode,

    @Schema(description = "평가 날짜", example = "2025-01-01")
    @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "yyyy-MM-dd")
    LocalDate date,

    @Schema(description = "평가 시간", example = "10:30")
    @JsonFormat(shape = JsonFormat.Shape.STRING, pattern = "HH:mm")
    LocalTime time,

    @Schema(description = "평가 타임존", example = "Asia/Seoul")
    @Size(max = 64) String zoneId
) {

  public PolicyTestForm toForm() {
    PolicyTestForm form = new PolicyTestForm();
    form.setTenantId(tenantId);
    form.setUserId(userId);
    form.setGroupIds(join(groupIds));
    form.setClientIp(clientIp);
    form.setCountryCode(normalizeCountryCode(countryCode));
    if (date != null) {
      form.setDate(date.format(DateTimeFormatter.ISO_DATE));
    }
    if (time != null) {
      form.setTime(time.format(DateTimeFormatter.ISO_TIME));
    }
    form.setZoneId(zoneId);
    return form;
  }

  private String join(List<String> values) {
    if (values == null || values.isEmpty()) {
      return null;
    }
    return values.stream()
        .filter(Objects::nonNull)
        .map(String::trim)
        .filter(StringUtils::hasText)
        .collect(Collectors.joining("\n"));
  }

  private String normalizeCountryCode(String value) {
    if (!StringUtils.hasText(value)) {
      return value;
    }
    return value.trim().toUpperCase(Locale.ROOT);
  }
}

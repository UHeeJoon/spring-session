package multitenant.security.policy.api.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEffect;
import multitenant.security.policy.web.dto.PolicyCreationForm;

public record SessionPolicyUpsertRequest(
    @Schema(description = "정책 이름", example = "tenant1 business hours allow")
    @NotBlank @Size(max = 200) String name,

    @Schema(description = "적용 대상 테넌트 ID", example = "tenant1")
    @NotBlank @Size(max = 128) @Pattern(regexp = "^[A-Za-z0-9_-]+$", message = "테넌트 ID는 영문, 숫자, 하이픈, 언더스코어만 사용할 수 있습니다.")
    String tenantId,

    @Schema(description = "정책 조건 유형", example = "TIME_WINDOW")
    @NotNull PolicyConditionType conditionType,

    @Schema(description = "정책 효과(허용/차단)", example = "ALLOW")
    @NotNull PolicyEffect effect,

    @Schema(description = "우선순위(낮을수록 선행)", example = "100", defaultValue = "100")
    Integer priority,

    @Schema(description = "활성 여부", example = "true", defaultValue = "true")
    Boolean active,

    @Schema(description = "포함할 그룹 목록", example = "[\"engineering\", \"finance\"]")
    @Size(max = 50) List<String> includeGroups,

    @Schema(description = "제외할 그룹 목록", example = "[\"contractors\"]")
    @Size(max = 50) List<String> excludeGroups,

    @Schema(description = "포함할 사용자 목록", example = "[\"alice\"]")
    @Size(max = 100) List<String> includeUsers,

    @Schema(description = "제외할 사용자 목록", example = "[\"bob\"]")
    @Size(max = 100) List<String> excludeUsers,

    @Schema(description = "허용할 IP CIDR 목록", example = "[\"10.0.0.0/8\"]")
    @Size(max = 100) List<String> ipCidrs,

    @Schema(description = "허용할 국가 코드 목록", example = "[\"KR\", \"US\"]")
    @Size(max = 100) List<String> countries,

    @Schema(description = "조건에 사용할 타임존 ID", example = "Asia/Seoul")
    @Size(max = 64) String timeZoneId,

    @Schema(description = "조건 시작 시간(HH:mm)", example = "09:00")
    @Pattern(regexp = "^$|^[0-2]\\d:[0-5]\\d$", message = "시간은 HH:mm 형식이어야 합니다.")
    String timeStart,

    @Schema(description = "조건 종료 시간(HH:mm)", example = "18:00")
    @Pattern(regexp = "^$|^[0-2]\\d:[0-5]\\d$", message = "시간은 HH:mm 형식이어야 합니다.")
    String timeEnd,

    @Schema(description = "최대 동시 세션 수(0은 무제한)", example = "3")
    Integer maxSessions,

    @Schema(description = "최대 유휴 시간(분)", example = "30")
    Integer maxIdleMinutes,

    @Schema(description = "최대 세션 수명(분)", example = "480")
    Integer maxDurationMinutes
) {

  public PolicyCreationForm toForm() {
    PolicyCreationForm form = new PolicyCreationForm();
    form.setName(name);
    form.setTenantId(tenantId);
    form.setConditionType(conditionType);
    form.setEffect(effect);
    form.setPriority(priority == null ? 100 : priority);
    form.setActive(active == null || active);
    form.setGroupIds(join(includeGroups));
    form.setExcludedGroupIds(join(excludeGroups));
    form.setUserIds(join(includeUsers));
    form.setExcludedUserIds(join(excludeUsers));
    form.setIpCidrs(join(ipCidrs));
    form.setCountries(join(countries, value -> value.toUpperCase(Locale.ROOT)));
    form.setTimeZoneId(timeZoneId);
    form.setTimeStart(timeStart);
    form.setTimeEnd(timeEnd);
    form.setMaxSessions(maxSessions);
    form.setMaxIdleMinutes(maxIdleMinutes);
    form.setMaxDurationMinutes(maxDurationMinutes);
    return form;
  }

  private String join(List<String> values) {
    return join(values, String::trim);
  }

  private String join(List<String> values, Function<String, String> formatter) {
    if (values == null || values.isEmpty()) {
      return null;
    }
    return values.stream()
        .filter(Objects::nonNull)
        .map(String::trim)
        .filter(value -> !value.isEmpty())
        .map(formatter)
        .collect(Collectors.joining("\n"));
  }
}

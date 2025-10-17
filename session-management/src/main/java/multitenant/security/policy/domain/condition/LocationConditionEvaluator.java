package multitenant.security.policy.domain.condition;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import multitenant.security.policy.domain.PolicyConditionType;
import multitenant.security.policy.domain.PolicyEvaluationContext;
import multitenant.security.policy.domain.SessionPolicyRule;
import org.springframework.stereotype.Component;

@Component
public class LocationConditionEvaluator implements PolicyConditionEvaluator {

  private final ObjectMapper objectMapper;

  public LocationConditionEvaluator(ObjectMapper objectMapper) {
    this.objectMapper = objectMapper;
  }

  @Override
  public boolean supports(PolicyConditionType conditionType) {
    return conditionType == PolicyConditionType.LOCATION;
  }

  @Override
  public boolean matches(SessionPolicyRule rule, PolicyEvaluationContext context) {
    if (context.countryCode() == null || context.countryCode().isBlank()) {
      return false;
    }
    try {
      LocationCondition condition =
          objectMapper.readValue(rule.conditionValue(), LocationCondition.class);
      List<String> countries =
          condition.countries() == null ? Collections.emptyList() : condition.countries();
      if (countries.isEmpty()) {
        return false;
      }
      String normalized = normalize(context.countryCode());
      for (String country : countries) {
        if (country != null && normalize(country).equals(normalized)) {
          return true;
        }
      }
      return false;
    } catch (Exception ex) {
      return false;
    }
  }

  private String normalize(String country) {
    return country.trim().toUpperCase(Locale.ROOT);
  }

  private record LocationCondition(List<String> countries) {
  }
}

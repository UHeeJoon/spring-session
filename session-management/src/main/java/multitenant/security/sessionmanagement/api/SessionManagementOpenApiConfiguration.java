package multitenant.security.sessionmanagement.api;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@ConditionalOnClass(OpenAPI.class)
public class SessionManagementOpenApiConfiguration {

  public static final String SECURITY_SCHEME_NAME = "sessionManagementAuth";

  @Bean
  @ConditionalOnMissingBean(name = "sessionManagementOpenAPI")
  public OpenAPI sessionManagementOpenAPI() {
    return new OpenAPI()
        .components(new Components().addSecuritySchemes(
            SECURITY_SCHEME_NAME,
            new SecurityScheme()
                .type(SecurityScheme.Type.HTTP)
                .scheme("basic")
                .description("세션 관리 API 접근을 위한 Basic 인증")))
        .addSecurityItem(new SecurityRequirement().addList(SECURITY_SCHEME_NAME))
        .info(new Info()
            .title("Session Management API")
            .description("APIs for session policy management, risk evaluation, and session control.")
            .version("1.0.0"));
  }
}

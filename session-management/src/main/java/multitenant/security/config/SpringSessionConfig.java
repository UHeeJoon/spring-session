package multitenant.security.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.session.config.annotation.web.http.EnableSpringHttpSession;

/**
 * Spring Session 활성화 설정
 *
 * <p>이 설정은 Spring Session HTTP filter를 활성화하여
 * HttpSession을 Redis/JDBC에 저장할 수 있게 합니다.</p>
 *
 * <p>주의: @EnableSpringHttpSession은 자동으로 SessionRepository bean을 찾아서 사용합니다.
 * 우리의 경우 ResilientSessionRepository가 @Primary로 지정되어 있어 자동으로 선택됩니다.</p>
 */
@Configuration
@EnableSpringHttpSession
public class SpringSessionConfig {
    // No additional configuration needed
    // The @EnableSpringHttpSession annotation will automatically:
    // 1. Register the springSessionRepositoryFilter (Spring Session HTTP filter)
    // 2. Find the @Primary FindByIndexNameSessionRepository bean (ResilientSessionRepository)
    // 3. Use that repository for all session operations
}

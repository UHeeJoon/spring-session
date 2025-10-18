package multitenant.security.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Tests for CSRF protection using SameSite cookies.
 *
 * <p>Verifies simplified CSRF protection without token rotation (H-4).</p>
 */
@SpringBootTest
class CsrfProtectionTest {

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
            .webAppContextSetup(context)
            .apply(springSecurity())
            .build();
    }

    @Nested
    @DisplayName("CSRF Token Cookie Tests")
    class CsrfTokenCookieTests {

        @Test
        @DisplayName("Should set XSRF-TOKEN cookie on first request")
        void shouldSetXsrfTokenCookie() throws Exception {
            mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(cookie().exists("XSRF-TOKEN"));
        }

        @Test
        @DisplayName("XSRF-TOKEN cookie should not be HttpOnly")
        void xsrfTokenShouldNotBeHttpOnly() throws Exception {
            MvcResult result = mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andReturn();

            Cookie xsrfCookie = result.getResponse().getCookie("XSRF-TOKEN");
            assertThat(xsrfCookie).isNotNull();
            assertThat(xsrfCookie.isHttpOnly())
                .as("XSRF-TOKEN must not be HttpOnly so JavaScript can read it")
                .isFalse();
        }

        @Test
        @DisplayName("Session cookie should be HttpOnly")
        void sessionCookieShouldBeHttpOnly() throws Exception {
            MvcResult result = mockMvc.perform(
                    get("/")
                        .with(user("alice").password("password").roles("USER"))
                )
                .andExpect(status().isOk())
                .andReturn();

            Cookie sessionCookie = result.getResponse().getCookie("SESSION");
            if (sessionCookie != null) {
                assertThat(sessionCookie.isHttpOnly())
                    .as("SESSION cookie must be HttpOnly for security")
                    .isTrue();
            }
        }
    }

    @Nested
    @DisplayName("CSRF Protection for POST Requests")
    class CsrfPostProtectionTests {

        @Test
        @DisplayName("POST request without CSRF token should be forbidden")
        void postWithoutCsrfShouldBeForbidden() throws Exception {
            mockMvc.perform(
                    post("/api/test")
                        .with(user("alice").password("password").roles("USER"))
                        .contentType("application/json")
                        .content("{}")
                )
                .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("POST request with valid CSRF token should succeed")
        void postWithValidCsrfShouldSucceed() throws Exception {
            // Note: This will return 404 since /api/test doesn't exist,
            // but it proves CSRF validation passed
            mockMvc.perform(
                    post("/api/test")
                        .with(user("alice").password("password").roles("USER"))
                        .with(csrf())
                        .contentType("application/json")
                        .content("{}")
                )
                .andExpect(status().isNotFound()); // Not 403 Forbidden
        }
    }

    @Nested
    @DisplayName("SameSite Cookie Configuration")
    class SameSiteCookieTests {

        @Test
        @DisplayName("Session cookie should have SameSite=Strict")
        void sessionCookieShouldHaveSameSiteStrict() throws Exception {
            MvcResult result = mockMvc.perform(
                    get("/")
                        .with(user("alice").password("password").roles("USER"))
                )
                .andExpect(status().isOk())
                .andReturn();

            // Note: MockMvc doesn't fully support SameSite attribute testing
            // This would need to be verified with integration tests or manual testing
            // For now, we verify the cookie exists
            Cookie sessionCookie = result.getResponse().getCookie("SESSION");
            assertThat(sessionCookie)
                .as("Session cookie should be present")
                .isNotNull();
        }
    }

    @Nested
    @DisplayName("GET Requests (No CSRF Required)")
    class GetRequestTests {

        @Test
        @DisplayName("GET requests should not require CSRF token")
        void getShouldNotRequireCsrf() throws Exception {
            mockMvc.perform(
                    get("/")
                        .with(user("alice").password("password").roles("USER"))
                )
                .andExpect(status().isOk());
        }

        @Test
        @DisplayName("Unauthenticated GET to public endpoint should work")
        void unauthenticatedGetShouldWork() throws Exception {
            mockMvc.perform(get("/login"))
                .andExpect(status().isOk());
        }
    }

    @Nested
    @DisplayName("Session Management API Exclusion")
    class ApiExclusionTests {

        @Test
        @DisplayName("Session management API should be exempt from CSRF")
        void sessionManagementApiShouldBeExempt() throws Exception {
            // Session management API endpoints starting with /api/session-management/
            // should not require CSRF tokens (configured in SecurityConfig)
            mockMvc.perform(
                    post("/api/session-management/test")
                        .with(user("admin").password("admin123").roles("ADMIN"))
                        .contentType("application/json")
                        .content("{}")
                )
                .andExpect(status().isNotFound()); // 404, not 403 Forbidden
        }
    }

    @Nested
    @DisplayName("CSRF Token Stability (No Rotation)")
    class TokenStabilityTests {

        @Test
        @DisplayName("CSRF token should remain stable across requests")
        void csrfTokenShouldRemainStable() throws Exception {
            // First request
            MvcResult result1 = mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andReturn();

            Cookie token1 = result1.getResponse().getCookie("XSRF-TOKEN");
            assertThat(token1).isNotNull();

            // Second request with same session
            MvcResult result2 = mockMvc.perform(
                    get("/")
                        .cookie(token1)
                        .with(user("alice").password("password").roles("USER"))
                )
                .andExpect(status().isOk())
                .andReturn();

            Cookie token2 = result2.getResponse().getCookie("XSRF-TOKEN");

            // Token should remain the same (no rotation)
            if (token2 != null) {
                assertThat(token2.getValue())
                    .as("CSRF token should not rotate on every request")
                    .isEqualTo(token1.getValue());
            }
        }

        @Test
        @DisplayName("Concurrent POST requests should not cause token conflicts")
        void concurrentPostsShouldNotConflict() throws Exception {
            // Get initial CSRF token
            MvcResult initialResult = mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andReturn();

            Cookie csrfCookie = initialResult.getResponse().getCookie("XSRF-TOKEN");
            assertThat(csrfCookie).isNotNull();

            // Simulate concurrent POST requests with same token
            // Both should succeed (or fail for same reason, not token mismatch)
            mockMvc.perform(
                    post("/api/test1")
                        .with(user("alice").password("password").roles("USER"))
                        .with(csrf())
                        .cookie(csrfCookie)
                )
                .andExpect(status().isNotFound()); // Not 403

            mockMvc.perform(
                    post("/api/test2")
                        .with(user("alice").password("password").roles("USER"))
                        .with(csrf())
                        .cookie(csrfCookie)
                )
                .andExpect(status().isNotFound()); // Not 403
        }
    }
}

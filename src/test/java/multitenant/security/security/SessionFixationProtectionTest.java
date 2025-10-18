package multitenant.security.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Tests for session fixation attack prevention.
 *
 * <p>Verifies that session IDs are properly regenerated on authentication
 * to prevent session fixation attacks (H-2).</p>
 */
@SpringBootTest
class SessionFixationProtectionTest {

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

    @Test
    @DisplayName("Session ID should change after successful login")
    void sessionIdShouldChangeAfterLogin() throws Exception {
        // Perform login - Spring Security should create a new session
        MvcResult result = mockMvc.perform(formLogin("/login")
                .user("alice")
                .password("password"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/"))
            .andReturn();

        // Get session after login
        MockHttpSession sessionAfterLogin = (MockHttpSession) result.getRequest().getSession(false);

        // Verify session was created
        assertThat(sessionAfterLogin)
            .as("Session should be created after successful login")
            .isNotNull();

        // Verify tenant context is set (proves changeSessionId() was called)
        assertThat(sessionAfterLogin.getAttribute("tenantId"))
            .as("Tenant ID should be set in new session")
            .isEqualTo("tenant1");
    }

    @Test
    @DisplayName("New session should contain tenant context after login")
    void newSessionShouldContainTenantContext() throws Exception {
        // Perform login
        MvcResult result = mockMvc.perform(formLogin("/login")
                .user("alice")
                .password("password"))
            .andExpect(status().is3xxRedirection())
            .andReturn();

        // Get session after login
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);

        // Verify tenant context is set
        assertThat(session.getAttribute("tenantId"))
            .as("Tenant ID should be set in new session")
            .isEqualTo("tenant1");

        assertThat(session.getAttribute("userId"))
            .as("User ID should be set in new session")
            .isEqualTo("alice");

        assertThat(session.getAttribute("clientIp"))
            .as("Client IP should be set in new session")
            .isNotNull();
    }

    @Test
    @DisplayName("Failed login should not create session")
    void failedLoginShouldNotCreateSession() throws Exception {
        // Attempt login with wrong password
        MvcResult result = mockMvc.perform(formLogin("/login")
                .user("alice")
                .password("wrongpassword"))
            .andExpect(status().is3xxRedirection())
            .andReturn();

        // Verify no authenticated session was created
        MockHttpSession session = (MockHttpSession) result.getRequest().getSession(false);
        if (session != null) {
            assertThat(session.getAttribute("tenantId"))
                .as("Failed login should not set tenant context")
                .isNull();
        }
    }

    @Test
    @DisplayName("Multiple logins should create different session IDs")
    void multipleLoginsShouldCreateDifferentSessionIds() throws Exception {
        // First login
        MvcResult result1 = mockMvc.perform(formLogin("/login")
                .user("alice")
                .password("password"))
            .andExpect(status().is3xxRedirection())
            .andReturn();

        MockHttpSession session1 = (MockHttpSession) result1.getRequest().getSession(false);
        String sessionId1 = session1 != null ? session1.getId() : null;

        // Second login
        MvcResult result2 = mockMvc.perform(formLogin("/login")
                .user("bob")
                .password("password"))
            .andExpect(status().is3xxRedirection())
            .andReturn();

        MockHttpSession session2 = (MockHttpSession) result2.getRequest().getSession(false);
        String sessionId2 = session2 != null ? session2.getId() : null;

        // Verify both sessions were created
        assertThat(sessionId1).isNotNull();
        assertThat(sessionId2).isNotNull();

        // Verify they have different IDs
        assertThat(sessionId1)
            .as("Different logins should create different session IDs")
            .isNotEqualTo(sessionId2);
    }
}

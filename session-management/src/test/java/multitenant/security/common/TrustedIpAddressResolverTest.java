package multitenant.security.common;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import jakarta.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * Tests for TrustedIpAddressResolver.
 *
 * <p>Verifies IP spoofing prevention through trusted proxy validation (H-3).</p>
 */
class TrustedIpAddressResolverTest {

    @Nested
    @DisplayName("Constructor tests")
    class ConstructorTests {

        @Test
        @DisplayName("Should accept valid CIDR ranges")
        void shouldAcceptValidCidrRanges() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32")
            );

            assertThat(resolver).isNotNull();
        }

        @Test
        @DisplayName("Should reject invalid CIDR notation")
        void shouldRejectInvalidCidrNotation() {
            assertThatThrownBy(() -> new TrustedIpAddressResolver(List.of("invalid-cidr")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Invalid CIDR notation");
        }

        @Test
        @DisplayName("Should handle empty trusted proxies list")
        void shouldHandleEmptyList() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(List.of());
            assertThat(resolver).isNotNull();
        }

        @Test
        @DisplayName("Should filter out null and blank values")
        void shouldFilterNullAndBlank() {
            List<String> list = new ArrayList<>(Arrays.asList("10.0.0.0/8", null, "", "  ", "192.168.0.0/16"));
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(list);

            assertThat(resolver).isNotNull();
        }
    }

    @Nested
    @DisplayName("Direct connection tests")
    class DirectConnectionTests {

        @Test
        @DisplayName("Should return remoteAddr when no X-Forwarded-For header")
        void shouldReturnRemoteAddrWhenNoHeader() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("203.0.113.42");
            when(request.getHeader("X-Forwarded-For")).thenReturn(null);

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp).isEqualTo("203.0.113.42");
        }

        @Test
        @DisplayName("Should return remoteAddr when X-Forwarded-For is blank")
        void shouldReturnRemoteAddrWhenHeaderBlank() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("203.0.113.42");
            when(request.getHeader("X-Forwarded-For")).thenReturn("   ");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp).isEqualTo("203.0.113.42");
        }
    }

    @Nested
    @DisplayName("Trusted proxy tests")
    class TrustedProxyTests {

        @Test
        @DisplayName("Should accept X-Forwarded-For from trusted proxy")
        void shouldAcceptFromTrustedProxy() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5"); // Trusted proxy
            when(request.getHeader("X-Forwarded-For")).thenReturn("203.0.113.42");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should use client IP from X-Forwarded-For when proxy is trusted")
                .isEqualTo("203.0.113.42");
        }

        @Test
        @DisplayName("Should extract first IP from X-Forwarded-For chain")
        void shouldExtractFirstIpFromChain() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5");
            when(request.getHeader("X-Forwarded-For")).thenReturn("203.0.113.42, 198.51.100.17, 10.0.0.2");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should extract leftmost IP from X-Forwarded-For chain")
                .isEqualTo("203.0.113.42");
        }

        @Test
        @DisplayName("Should work with multiple trusted CIDR ranges")
        void shouldWorkWithMultipleCidrRanges() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            );

            HttpServletRequest request1 = mock(HttpServletRequest.class);
            when(request1.getRemoteAddr()).thenReturn("10.5.10.20");
            when(request1.getHeader("X-Forwarded-For")).thenReturn("203.0.113.1");

            HttpServletRequest request2 = mock(HttpServletRequest.class);
            when(request2.getRemoteAddr()).thenReturn("192.168.1.50");
            when(request2.getHeader("X-Forwarded-For")).thenReturn("203.0.113.2");

            assertThat(resolver.resolve(request1)).isEqualTo("203.0.113.1");
            assertThat(resolver.resolve(request2)).isEqualTo("203.0.113.2");
        }

        @Test
        @DisplayName("Should work with localhost")
        void shouldWorkWithLocalhost() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("127.0.0.1/32")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("127.0.0.1");
            when(request.getHeader("X-Forwarded-For")).thenReturn("203.0.113.42");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp).isEqualTo("203.0.113.42");
        }
    }

    @Nested
    @DisplayName("Untrusted proxy tests (spoofing prevention)")
    class UntrustedProxyTests {

        @Test
        @DisplayName("Should ignore X-Forwarded-For from untrusted proxy")
        void shouldIgnoreFromUntrustedProxy() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("203.0.113.99"); // Not in trusted range
            when(request.getHeader("X-Forwarded-For")).thenReturn("1.2.3.4");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should ignore X-Forwarded-For from untrusted proxy and use remoteAddr")
                .isEqualTo("203.0.113.99");
        }

        @Test
        @DisplayName("Should prevent IP spoofing attack")
        void shouldPreventIpSpoofingAttack() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            // Attacker tries to spoof IP by setting X-Forwarded-For
            HttpServletRequest attackRequest = mock(HttpServletRequest.class);
            when(attackRequest.getRemoteAddr()).thenReturn("203.0.113.66"); // Attacker's real IP
            when(attackRequest.getHeader("X-Forwarded-For")).thenReturn("1.2.3.4"); // Spoofed IP

            String resolvedIp = resolver.resolve(attackRequest);

            assertThat(resolvedIp)
                .as("Should use attacker's real IP, not spoofed value")
                .isEqualTo("203.0.113.66");
        }

        @Test
        @DisplayName("Should reject when no trusted proxies configured")
        void shouldRejectWhenNoTrustedProxies() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(List.of());

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5");
            when(request.getHeader("X-Forwarded-For")).thenReturn("203.0.113.42");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should ignore X-Forwarded-For when no trusted proxies configured")
                .isEqualTo("10.0.0.5");
        }
    }

    @Nested
    @DisplayName("Invalid IP handling")
    class InvalidIpHandlingTests {

        @Test
        @DisplayName("Should fallback to remoteAddr when X-Forwarded-For is invalid")
        void shouldFallbackWhenInvalidForwardedIp() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5");
            when(request.getHeader("X-Forwarded-For")).thenReturn("not-an-ip");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should fallback to remoteAddr when X-Forwarded-For contains invalid IP")
                .isEqualTo("10.0.0.5");
        }

        @Test
        @DisplayName("Should fallback when X-Forwarded-For is empty string")
        void shouldFallbackWhenEmptyForwardedIp() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5");
            when(request.getHeader("X-Forwarded-For")).thenReturn(",");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should fallback to remoteAddr when X-Forwarded-For is empty")
                .isEqualTo("10.0.0.5");
        }

        @Test
        @DisplayName("Should handle malformed X-Forwarded-For gracefully")
        void shouldHandleMalformedHeader() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("10.0.0.0/8")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("10.0.0.5");
            when(request.getHeader("X-Forwarded-For")).thenReturn(";;;invalid;;;");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp)
                .as("Should handle malformed header gracefully")
                .isEqualTo("10.0.0.5");
        }
    }

    @Nested
    @DisplayName("IPv6 support")
    class Ipv6SupportTests {

        @Test
        @DisplayName("Should handle IPv6 addresses")
        void shouldHandleIpv6() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("::1/128") // IPv6 localhost
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("::1");
            when(request.getHeader("X-Forwarded-For")).thenReturn("2001:db8::1");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp).isEqualTo("2001:db8::1");
        }

        @Test
        @DisplayName("Should handle IPv6 CIDR ranges")
        void shouldHandleIpv6Cidr() {
            TrustedIpAddressResolver resolver = new TrustedIpAddressResolver(
                List.of("2001:db8::/32")
            );

            HttpServletRequest request = mock(HttpServletRequest.class);
            when(request.getRemoteAddr()).thenReturn("2001:db8::5");
            when(request.getHeader("X-Forwarded-For")).thenReturn("203.0.113.42");

            String resolvedIp = resolver.resolve(request);

            assertThat(resolvedIp).isEqualTo("203.0.113.42");
        }
    }
}

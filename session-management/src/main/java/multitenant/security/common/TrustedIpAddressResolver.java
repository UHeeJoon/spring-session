package multitenant.security.common;

import inet.ipaddr.AddressStringException;
import inet.ipaddr.IPAddress;
import inet.ipaddr.IPAddressString;
import jakarta.servlet.http.HttpServletRequest;
import java.util.List;
import java.util.Objects;
import lombok.extern.slf4j.Slf4j;

/**
 * Resolves the real client IP address from an HTTP request while preventing IP spoofing attacks.
 *
 * <p>This resolver validates the X-Forwarded-For header against a list of trusted proxy CIDR ranges.
 * Only requests from trusted proxies will have their X-Forwarded-For header honored.</p>
 *
 * <h3>Security Model</h3>
 * <ul>
 *   <li>Direct connections: Uses {@code request.getRemoteAddr()} (no X-Forwarded-For check)</li>
 *   <li>Proxied connections: Validates proxy IP against trusted CIDR ranges</li>
 *   <li>Untrusted proxies: Ignores X-Forwarded-For and falls back to remote address</li>
 * </ul>
 *
 * @since 1.0
 */
@Slf4j
public class TrustedIpAddressResolver {

    private final List<IPAddress> trustedProxyCidrs;

    /**
     * Creates a resolver with trusted proxy CIDR ranges.
     *
     * @param trustedProxyCidrs list of CIDR notation strings (e.g., "10.0.0.0/8", "172.16.0.0/12")
     * @throws IllegalArgumentException if any CIDR string is invalid
     */
    public TrustedIpAddressResolver(List<String> trustedProxyCidrs) {
        if (trustedProxyCidrs == null) {
            this.trustedProxyCidrs = List.of();
        } else {
            this.trustedProxyCidrs = trustedProxyCidrs.stream()
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(cidr -> !cidr.isEmpty())
                .map(cidr -> {
                    try {
                        IPAddressString addressString = new IPAddressString(cidr);
                        if (!addressString.isValid()) {
                            throw new IllegalArgumentException("Invalid CIDR notation: " + cidr);
                        }
                        return addressString.toAddress();
                    } catch (AddressStringException e) {
                        throw new IllegalArgumentException("Invalid CIDR notation: " + cidr, e);
                    }
                })
                .toList();
        }

        log.info("Initialized TrustedIpAddressResolver with {} trusted proxy ranges", this.trustedProxyCidrs.size());
    }

    /**
     * Resolves the client IP address from the HTTP request.
     *
     * <p>This method follows these steps:</p>
     * <ol>
     *   <li>Check if X-Forwarded-For header is present</li>
     *   <li>If present, validate the immediate proxy (remoteAddr) is trusted</li>
     *   <li>If trusted, extract the first IP from X-Forwarded-For</li>
     *   <li>Otherwise, fall back to remoteAddr</li>
     * </ol>
     *
     * @param request the HTTP servlet request
     * @return the resolved client IP address, never null
     */
    public String resolve(HttpServletRequest request) {
        String remoteAddr = request.getRemoteAddr();
        String forwardedFor = request.getHeader("X-Forwarded-For");

        // No X-Forwarded-For header, direct connection
        if (forwardedFor == null || forwardedFor.isBlank()) {
            return remoteAddr;
        }

        // Validate that the immediate proxy is trusted
        if (!isTrustedProxy(remoteAddr)) {
            log.warn("Ignoring X-Forwarded-For from untrusted proxy: {}", remoteAddr);
            return remoteAddr;
        }

        // Extract the first IP from X-Forwarded-For (the real client)
        String[] parts = forwardedFor.split(",");
        if (parts.length == 0) {
            log.warn("Empty X-Forwarded-For from proxy: {}", remoteAddr);
            return remoteAddr;
        }

        String clientIp = parts[0].trim();

        if (clientIp.isEmpty()) {
            log.warn("Empty client IP in X-Forwarded-For from proxy: {}", remoteAddr);
            return remoteAddr;
        }

        // Validate the extracted IP is a valid IP address
        try {
            IPAddressString addressString = new IPAddressString(clientIp);
            if (!addressString.isValid() || addressString.toAddress() == null) {
                log.warn("Invalid client IP '{}' in X-Forwarded-For from proxy: {}", clientIp, remoteAddr);
                return remoteAddr;
            }
        } catch (AddressStringException e) {
            log.warn("Invalid client IP '{}' in X-Forwarded-For from proxy: {}", clientIp, remoteAddr);
            return remoteAddr;
        }

        return clientIp;
    }

    /**
     * Checks if the given IP address belongs to a trusted proxy range.
     *
     * @param ipAddress the IP address to check
     * @return true if the IP is within a trusted CIDR range, false otherwise
     */
    private boolean isTrustedProxy(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return false;
        }

        IPAddressString addressString = new IPAddressString(ipAddress.trim());
        if (!addressString.isValid()) {
            return false;
        }

        try {
            IPAddress address = addressString.toAddress();
            if (address == null) {
                return false;
            }

            for (IPAddress trustedRange : trustedProxyCidrs) {
                if (trustedRange.contains(address)) {
                    return true;
                }
            }

            return false;
        } catch (AddressStringException e) {
            return false;
        }
    }
}

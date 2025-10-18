package multitenant.security.common;

import java.util.Set;

/**
 * Interface for tenant-aware principals.
 * Provides type-safe access to tenant context without reflection.
 *
 * <p>This interface should be implemented by all security principal types
 * that participate in tenant-scoped operations.</p>
 *
 * @since 1.0
 */
public interface TenantAware {

    /**
     * Returns the tenant ID of the current principal.
     *
     * @return tenant identifier, never null
     */
    String getTenantId();

    /**
     * Returns the group IDs that the principal belongs to.
     *
     * @return set of group identifiers, never null (may be empty)
     */
    Set<String> getGroups();

    /**
     * Returns the user ID of the current principal.
     *
     * @return user identifier, never null
     */
    String getUserId();

    /**
     * Returns the country code of the current principal.
     *
     * @return ISO 3166-1 alpha-2 country code, may be null
     */
    String getCountryCode();
}

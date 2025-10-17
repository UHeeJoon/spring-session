package multitenant.security.config;

import multitenant.security.security.TenantUserDetails;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.provisioning.UserDetailsManager;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class InMemoryTenantUserDetailsManager implements UserDetailsManager {
    private final Map<String, TenantUserDetails> users = new ConcurrentHashMap<>();

    public InMemoryTenantUserDetailsManager(TenantUserDetails... users) {
        for (TenantUserDetails user : users) {
            this.users.put(user.getUsername(), user);
        }
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        TenantUserDetails user = users.get(username);
        if (user == null) {
            throw new UsernameNotFoundException("User not found: " + username);
        }
        return user;
    }

    @Override
    public void createUser(UserDetails user) {
        if (user instanceof TenantUserDetails tenantUser) {
            users.put(user.getUsername(), tenantUser);
        }
    }

    @Override
    public void updateUser(UserDetails user) {
        createUser(user);
    }

    @Override
    public void deleteUser(String username) {
        users.remove(username);
    }

    @Override
    public void changePassword(String oldPassword, String newPassword) {
        throw new UnsupportedOperationException("Not implemented");
    }

    @Override
    public boolean userExists(String username) {
        return users.containsKey(username);
    }
}

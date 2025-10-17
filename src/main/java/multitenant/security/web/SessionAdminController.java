package multitenant.security.web;

import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.*;

@RestController
@RequestMapping("/admin/sessions")
public class SessionAdminController {

    private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;
    private final StringRedisTemplate redis;

    public SessionAdminController(FindByIndexNameSessionRepository<? extends Session> sessionRepository, StringRedisTemplate redis) {
        this.sessionRepository = sessionRepository;
        this.redis = redis;
    }

    @PostMapping("/expire/tenant/{tenantId}")
    public ResponseEntity<Map<String, Object>> expireByTenant(@PathVariable String tenantId) {
        Set<String> removed = scanAndExpireByAttribute("tenantId", tenantId);
        return ResponseEntity.ok(Map.of("expired", removed.size(), "sessionIds", removed));
    }

    @PostMapping("/expire/group/{tenantId}/{group}")
    public ResponseEntity<Map<String, Object>> expireByGroup(@PathVariable String tenantId, @PathVariable String group) {
        Set<String> removed = scanAndExpireByTenantAndGroup(tenantId, group);
        return ResponseEntity.ok(Map.of("expired", removed.size(), "sessionIds", removed));
    }

    @PostMapping("/expire/user/{username}")
    public ResponseEntity<Map<String, Object>> expireByUser(@PathVariable String username) {
        Map<String, ? extends Session> sessions = sessionRepository.findByIndexNameAndIndexValue(FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME, username);
        Set<String> removed = new HashSet<>();
        for (String sid : sessions.keySet()) {
            sessionRepository.deleteById(sid);
            removed.add(sid);
        }
        return ResponseEntity.ok(Map.of("expired", removed.size(), "sessionIds", removed));
    }

    private Set<String> scanAndExpireByAttribute(String attrKey, String attrValue) {
        // Session keys pattern based on namespace from application.yml: octatco:sso
        String prefix = "octatco:sso:sessions:";
        Set<String> removed = new HashSet<>();
        RedisConnection conn = redis.getRequiredConnectionFactory().getConnection();
        try (var cursor = conn.scan(org.springframework.data.redis.core.ScanOptions.scanOptions().match(prefix + "*").count(1000).build())) {
            while (cursor.hasNext()) {
                byte[] key = cursor.next();
                Map<byte[], byte[]> map = conn.hGetAll(key);
                byte[] v = map.get(("sessionAttr:" + attrKey).getBytes(StandardCharsets.UTF_8));
                if (v != null && attrValue.equals(new String(v, StandardCharsets.UTF_8))) {
                    String sid = new String(key, StandardCharsets.UTF_8).substring(prefix.length());
                    sessionRepository.deleteById(sid);
                    removed.add(sid);
                }
            }
        }
        return removed;
    }

    private Set<String> scanAndExpireByTenantAndGroup(String tenantId, String group) {
        String prefix = "octatco:sso:sessions:";
        Set<String> removed = new HashSet<>();
        RedisConnection conn = redis.getRequiredConnectionFactory().getConnection();
        try (var cursor = conn.scan(org.springframework.data.redis.core.ScanOptions.scanOptions().match(prefix + "*").count(1000).build())) {
            while (cursor.hasNext()) {
                byte[] key = cursor.next();
                Map<byte[], byte[]> map = conn.hGetAll(key);
                byte[] vt = map.get("sessionAttr:tenantId".getBytes(StandardCharsets.UTF_8));
                if (vt == null || !tenantId.equals(new String(vt, StandardCharsets.UTF_8))) continue;
                byte[] vg = map.get("sessionAttr:groupsCsv".getBytes(StandardCharsets.UTF_8));
                if (vg == null) continue;
                String gs = new String(vg, StandardCharsets.UTF_8);
                boolean contains = Arrays.stream(gs.replace("[", "").replace("]", "").split(","))
                        .map(String::trim).anyMatch(group::equals);
                if (contains) {
                    String sid = new String(key, StandardCharsets.UTF_8).substring(prefix.length());
                    sessionRepository.deleteById(sid);
                    removed.add(sid);
                }
            }
        }
        return removed;
    }
}

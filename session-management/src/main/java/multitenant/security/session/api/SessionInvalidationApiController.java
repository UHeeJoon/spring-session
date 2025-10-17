package multitenant.security.session.api;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import multitenant.security.session.api.dto.SessionExpirationResponse;
import multitenant.security.sessionmanagement.api.SessionManagementOpenApiConfiguration;
import org.springframework.data.redis.connection.RedisConnection;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.session.FindByIndexNameSessionRepository;
import org.springframework.session.Session;
import org.springframework.util.StringUtils;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session-management/sessions")
@Tag(name = "Sessions", description = "Session invalidation APIs")
@SecurityRequirement(name = SessionManagementOpenApiConfiguration.SECURITY_SCHEME_NAME)
@Validated
public class SessionInvalidationApiController {

  private static final String SESSION_KEY_PREFIX = "octatco:sso:sessions:";

  private final FindByIndexNameSessionRepository<? extends Session> sessionRepository;
  private final StringRedisTemplate redis;

  public SessionInvalidationApiController(
      FindByIndexNameSessionRepository<? extends Session> sessionRepository,
      StringRedisTemplate redis) {
    this.sessionRepository = sessionRepository;
    this.redis = redis;
  }

  @PostMapping("/expire/tenant/{tenantId}")
  @Operation(summary = "Expire tenant sessions", description = "Expires all sessions that belong to the given tenant.")
  public ResponseEntity<SessionExpirationResponse> expireTenant(@PathVariable String tenantId) {
    requireText(tenantId, "tenantId");
    Set<String> removed = scanAndExpireByAttribute("tenantId", tenantId.trim());
    String message = removed.isEmpty() ? "해당 테넌트의 활성 세션이 없습니다." : "세션 만료가 완료되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  @PostMapping("/expire/group/{tenantId}/{group}")
  @Operation(summary = "Expire tenant group sessions", description = "Expires sessions that belong to both the tenant and the specified group.")
  public ResponseEntity<SessionExpirationResponse> expireGroup(
      @PathVariable String tenantId,
      @PathVariable String group) {
    requireText(tenantId, "tenantId");
    requireText(group, "group");
    Set<String> removed = scanAndExpireByTenantAndGroup(tenantId.trim(), group.trim());
    String message = removed.isEmpty() ? "해당 조건과 일치하는 세션이 없습니다." : "그룹 세션 만료가 완료되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  @PostMapping("/expire/user/{username}")
  @Operation(summary = "Expire user sessions", description = "Expires sessions that belong to the specified username.")
  public ResponseEntity<SessionExpirationResponse> expireUser(@PathVariable String username) {
    requireText(username, "username");
    Map<String, ? extends Session> sessions = sessionRepository
        .findByIndexNameAndIndexValue(
            FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME,
            username.trim());
    Set<String> removed = new HashSet<>();
    if (sessions != null) {
      for (String sid : sessions.keySet()) {
        sessionRepository.deleteById(sid);
        removed.add(sid);
      }
    }
    String message = removed.isEmpty() ? "해당 사용자의 활성 세션이 없습니다." : "사용자 세션 만료가 완료되었습니다.";
    return ResponseEntity.ok(SessionExpirationResponse.of(removed, message));
  }

  private Set<String> scanAndExpireByAttribute(String attrKey, String attrValue) {
    Set<String> removed = new HashSet<>();
    RedisConnection conn = redis.getRequiredConnectionFactory().getConnection();
    ScanOptions options = ScanOptions.scanOptions()
        .match(SESSION_KEY_PREFIX + "*")
        .count(1000)
        .build();
    try (var cursor = conn.scan(options)) {
      while (cursor.hasNext()) {
        byte[] key = cursor.next();
        Map<byte[], byte[]> map = conn.hGetAll(key);
        byte[] v = map.get(("sessionAttr:" + attrKey).getBytes(StandardCharsets.UTF_8));
        if (v != null && attrValue.equals(new String(v, StandardCharsets.UTF_8))) {
          String sid = new String(key, StandardCharsets.UTF_8).substring(SESSION_KEY_PREFIX.length());
          sessionRepository.deleteById(sid);
          removed.add(sid);
        }
      }
    }
    return removed;
  }

  private Set<String> scanAndExpireByTenantAndGroup(String tenantId, String group) {
    Set<String> removed = new HashSet<>();
    RedisConnection conn = redis.getRequiredConnectionFactory().getConnection();
    ScanOptions options = ScanOptions.scanOptions()
        .match(SESSION_KEY_PREFIX + "*")
        .count(1000)
        .build();
    try (var cursor = conn.scan(options)) {
      while (cursor.hasNext()) {
        byte[] key = cursor.next();
        Map<byte[], byte[]> map = conn.hGetAll(key);
        byte[] vt = map.get("sessionAttr:tenantId".getBytes(StandardCharsets.UTF_8));
        if (vt == null || !tenantId.equals(new String(vt, StandardCharsets.UTF_8))) {
          continue;
        }
        byte[] vg = map.get("sessionAttr:groupsCsv".getBytes(StandardCharsets.UTF_8));
        if (vg == null) {
          continue;
        }
        String gs = new String(vg, StandardCharsets.UTF_8);
        boolean contains = Arrays.stream(gs.replace("[", "").replace("]", "").split(","))
            .map(String::trim)
            .anyMatch(group::equals);
        if (contains) {
          String sid = new String(key, StandardCharsets.UTF_8)
              .substring(SESSION_KEY_PREFIX.length());
          sessionRepository.deleteById(sid);
          removed.add(sid);
        }
      }
    }
    return removed;
  }

  private void requireText(String value, String label) {
    if (!StringUtils.hasText(value)) {
      throw new IllegalArgumentException(label + " 값은 필수입니다.");
    }
  }
}

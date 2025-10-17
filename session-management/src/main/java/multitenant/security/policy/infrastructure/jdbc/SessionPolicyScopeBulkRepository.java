package multitenant.security.policy.infrastructure.jdbc;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import multitenant.security.policy.application.admin.SessionPolicyScopeCommand;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SessionPolicyScopeBulkRepository {

  private static final String DELETE_SQL = "DELETE FROM session_policy_scopes "
      + "WHERE owner_type = 'POLICY' AND policy_id = :policyId";

  private static final String INSERT_SQL = "INSERT INTO session_policy_scopes "
      + "(owner_type, policy_id, rule_id, scope_type, scope_value, scope_role, created_at, created_by, updated_at, updated_by) "
      + "VALUES ('POLICY', :policyId, NULL, :scopeType, :scopeValue, :scopeRole, :timestamp, :actor, :timestamp, :actor)";

  private final NamedParameterJdbcTemplate jdbcTemplate;

  public SessionPolicyScopeBulkRepository(NamedParameterJdbcTemplate jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  public void replacePolicyScopes(Long policyId, Instant timestamp,
      List<SessionPolicyScopeCommand> scopes) {
    Map<String, Object> params = Map.of("policyId", policyId);
    jdbcTemplate.update(DELETE_SQL, params);

    if (scopes == null || scopes.isEmpty()) {
      return;
    }

    List<Map<String, Object>> batch = new ArrayList<>();
    Timestamp ts = Timestamp.from(timestamp);
    for (SessionPolicyScopeCommand scope : scopes) {
      Map<String, Object> row = new HashMap<>();
      row.put("policyId", policyId);
      row.put("scopeType", scope.scopeType().name());
      row.put("scopeValue", scope.normalizedValue());
      row.put("scopeRole", scope.scopeRole().name());
      row.put("timestamp", ts);
      row.put("actor", 0L);
      batch.add(row);
    }
    jdbcTemplate.batchUpdate(INSERT_SQL, batch.toArray(new Map[0]));
  }
}

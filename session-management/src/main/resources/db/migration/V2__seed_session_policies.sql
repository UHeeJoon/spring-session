INSERT INTO session_policies (
    name, description, session_policy_order, status, is_default,
    created_at, created_by, updated_at, updated_by
) VALUES
  ('tenant1-work-hours-allow', 'tenant1 업무 시간 허용', 100, 'ACTIVE', FALSE,
   CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0),
  ('default-allow', '기본 허용 정책', 1000, 'ACTIVE', TRUE,
   CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0);

INSERT INTO session_policy_assignments (
    policy_id, scope_type, scope_value, is_excluded,
    created_at, created_by, updated_at, updated_by
) VALUES
  (1, 'TENANT', 'tenant1', FALSE, CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0);

INSERT INTO session_policy_rules (
    policy_id, name, policy_rule_order, status,
    condition_type, conditions, access,
    session_max_lifetime_minutes, session_idle_timeout_minutes,
    persistent_cookie, mfa_required, mfa_frequency, mfa_lifetime_minutes,
    created_at, created_by, updated_at, updated_by
) VALUES
  (1, 'tenant1-business-hours', 1, 'ACTIVE',
   'TIME_WINDOW', '{"start":"06:00","end":"20:00","zone":"Asia/Seoul"}', 'ALLOW',
   NULL, NULL, FALSE, 'NOT_REQUIRED', NULL, NULL,
   CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0),
  (1, 'tenant1-block-night', 2, 'ACTIVE',
   'TIME_WINDOW', '{"start":"20:00","end":"06:00","zone":"Asia/Seoul"}', 'DENY',
   NULL, NULL, FALSE, 'NOT_REQUIRED', NULL, NULL,
   CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0),
  (2, 'default-allow-all', 1, 'ACTIVE',
   'TIME_WINDOW', '{"start":"00:00","end":"23:59","zone":"UTC"}', 'ALLOW',
   NULL, NULL, FALSE, 'NOT_REQUIRED', NULL, NULL,
   CURRENT_TIMESTAMP, 0, CURRENT_TIMESTAMP, 0);



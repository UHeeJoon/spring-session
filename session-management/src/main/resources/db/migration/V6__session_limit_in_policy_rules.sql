ALTER TABLE session_policy_rules
    ADD COLUMN session_max_sessions INTEGER NOT NULL DEFAULT 0;

UPDATE session_policy_rules spr
SET session_max_sessions = CASE
        WHEN spr.session_max_sessions = 0 THEN COALESCE((
            SELECT MAX(tl.max_sessions)
            FROM tenant_session_limit tl
                     JOIN session_policy_scopes s ON LOWER(tl.tenant_id) = LOWER(s.scope_value)
            WHERE s.owner_type = 'POLICY'
              AND s.scope_type = 'TENANT'
              AND s.scope_role = 'INCLUDE'
              AND s.policy_id = spr.policy_id
        ), 0)
        ELSE spr.session_max_sessions
    END,
    session_idle_timeout_minutes = CASE
        WHEN spr.session_idle_timeout_minutes IS NULL OR spr.session_idle_timeout_minutes <= 0 THEN (
            SELECT CASE
                       WHEN MAX(tl.max_idle_seconds) > 0
                           THEN (MAX(tl.max_idle_seconds) + 59) / 60
                       ELSE NULL
                       END
            FROM tenant_session_limit tl
                     JOIN session_policy_scopes s ON LOWER(tl.tenant_id) = LOWER(s.scope_value)
            WHERE s.owner_type = 'POLICY'
              AND s.scope_type = 'TENANT'
              AND s.scope_role = 'INCLUDE'
              AND s.policy_id = spr.policy_id
        )
        ELSE spr.session_idle_timeout_minutes
    END,
    session_max_lifetime_minutes = CASE
        WHEN spr.session_max_lifetime_minutes IS NULL OR spr.session_max_lifetime_minutes <= 0 THEN (
            SELECT CASE
                       WHEN MAX(tl.max_duration_seconds) > 0
                           THEN (MAX(tl.max_duration_seconds) + 59) / 60
                       ELSE NULL
                       END
            FROM tenant_session_limit tl
                     JOIN session_policy_scopes s ON LOWER(tl.tenant_id) = LOWER(s.scope_value)
            WHERE s.owner_type = 'POLICY'
              AND s.scope_type = 'TENANT'
              AND s.scope_role = 'INCLUDE'
              AND s.policy_id = spr.policy_id
        )
        ELSE spr.session_max_lifetime_minutes
    END
WHERE EXISTS (
    SELECT 1
    FROM tenant_session_limit tl
             JOIN session_policy_scopes s ON LOWER(tl.tenant_id) = LOWER(s.scope_value)
    WHERE s.owner_type = 'POLICY'
      AND s.scope_type = 'TENANT'
      AND s.scope_role = 'INCLUDE'
      AND s.policy_id = spr.policy_id
);

DROP TABLE IF EXISTS tenant_session_limit;

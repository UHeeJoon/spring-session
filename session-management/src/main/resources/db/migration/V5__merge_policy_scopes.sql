CREATE TABLE session_policy_scopes (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    owner_type VARCHAR(16) NOT NULL,
    policy_id BIGINT NULL,
    rule_id BIGINT NULL,
    scope_type VARCHAR(16) NOT NULL,
    scope_value VARCHAR(128) NOT NULL,
    scope_role VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    updated_by BIGINT NOT NULL,
    CONSTRAINT fk_session_policy_scopes_policy
        FOREIGN KEY (policy_id) REFERENCES session_policies (id) ON DELETE CASCADE,
    CONSTRAINT fk_session_policy_scopes_rule
        FOREIGN KEY (rule_id) REFERENCES session_policy_rules (id) ON DELETE CASCADE,
    CONSTRAINT ck_session_policy_scopes_owner CHECK (
        (owner_type = 'POLICY' AND policy_id IS NOT NULL AND rule_id IS NULL)
        OR (owner_type = 'RULE' AND rule_id IS NOT NULL)
    )
);

CREATE INDEX idx_session_policy_scopes_policy
    ON session_policy_scopes (policy_id);
CREATE INDEX idx_session_policy_scopes_rule
    ON session_policy_scopes (rule_id);
CREATE INDEX idx_session_policy_scopes_scope
    ON session_policy_scopes (scope_type, scope_value);

INSERT INTO session_policy_scopes (
    owner_type, policy_id, rule_id, scope_type, scope_value, scope_role,
    created_at, created_by, updated_at, updated_by
)
SELECT
    'POLICY',
    spa.policy_id,
    NULL,
    spa.scope_type,
    spa.scope_value,
    CASE WHEN spa.is_excluded THEN 'EXCLUDE' ELSE 'INCLUDE' END,
    spa.created_at,
    spa.created_by,
    spa.updated_at,
    spa.updated_by
FROM session_policy_assignments spa;

INSERT INTO session_policy_scopes (
    owner_type, policy_id, rule_id, scope_type, scope_value, scope_role,
    created_at, created_by, updated_at, updated_by
)
SELECT
    'RULE',
    NULL,
    sre.rule_id,
    sre.subject_type,
    sre.subject_value,
    'EXCLUDE',
    sre.created_at,
    sre.created_by,
    sre.created_at,
    sre.created_by
FROM session_rule_exclusions sre;

DROP TABLE session_rule_exclusions;
DROP TABLE session_policy_assignments;

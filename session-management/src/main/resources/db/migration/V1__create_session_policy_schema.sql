-- Session policy core tables
CREATE TABLE IF NOT EXISTS session_policies (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    session_policy_order INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    updated_by BIGINT NOT NULL,
    CONSTRAINT uk_session_policies_name UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS session_policy_assignments (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    policy_id BIGINT NOT NULL,
    scope_type VARCHAR(16) NOT NULL,
    scope_value VARCHAR(128) NOT NULL,
    is_excluded BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    updated_by BIGINT NOT NULL,
    CONSTRAINT fk_session_policy_assignments_policy_id
        FOREIGN KEY (policy_id) REFERENCES session_policies (id) ON DELETE CASCADE
);
CREATE INDEX  idx_session_policy_assign_scope
    ON session_policy_assignments (scope_type, scope_value);
CREATE INDEX  idx_session_policy_assign_policy
    ON session_policy_assignments (policy_id);

CREATE TABLE IF NOT EXISTS session_policy_rules (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    policy_id BIGINT NOT NULL,
    name VARCHAR(200) NOT NULL,
    policy_rule_order INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    condition_type VARCHAR(32) NOT NULL,
    conditions VARCHAR(4000) NOT NULL,
    access VARCHAR(16) NOT NULL DEFAULT 'ALLOW',
    session_max_lifetime_minutes INTEGER,
    session_idle_timeout_minutes INTEGER,
    persistent_cookie BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_required VARCHAR(32) NOT NULL DEFAULT 'NOT_REQUIRED',
    mfa_frequency VARCHAR(32),
    mfa_lifetime_minutes INTEGER,
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    updated_by BIGINT NOT NULL,
    CONSTRAINT fk_session_policy_rules_policy_id
        FOREIGN KEY (policy_id) REFERENCES session_policies (id) ON DELETE CASCADE
);
CREATE INDEX  idx_session_policy_rules_policy
    ON session_policy_rules (policy_id, policy_rule_order);
CREATE INDEX  idx_session_policy_rules_status
    ON session_policy_rules (status);

CREATE TABLE IF NOT EXISTS session_rule_exclusions (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    rule_id BIGINT NOT NULL,
    subject_type VARCHAR(16) NOT NULL DEFAULT 'USER',
    subject_value VARCHAR(128) NOT NULL,
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    CONSTRAINT fk_session_rule_exclusions_rule_id
        FOREIGN KEY (rule_id) REFERENCES session_policy_rules (id) ON DELETE CASCADE
);
CREATE INDEX idx_session_rule_exclusions_rule
    ON session_rule_exclusions (rule_id);
CREATE INDEX idx_session_rule_exclusions_subject
    ON session_rule_exclusions (subject_type, subject_value);

-- security level state/event tables
CREATE TABLE IF NOT EXISTS security_level_state (
    tenant_id   VARCHAR(64)  NOT NULL,
    user_id     VARCHAR(64)  NOT NULL,
    level       VARCHAR(16)  NOT NULL,
    expires_at  TIMESTAMP    NOT NULL,
    score       INTEGER      NOT NULL,
    updated_at  TIMESTAMP    NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS security_level_event (
    id            BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     VARCHAR(64)  NOT NULL,
    user_id       VARCHAR(64)  NOT NULL,
    action_type   VARCHAR(64)  NOT NULL,
    action_detail VARCHAR(255),
    occurred_at   TIMESTAMP    NOT NULL
);

CREATE INDEX idx_security_event_user
    ON security_level_event (tenant_id, user_id, occurred_at);

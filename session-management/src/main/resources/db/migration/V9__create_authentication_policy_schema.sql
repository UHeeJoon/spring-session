-- ================================================================
-- Phase 1: Authentication Policy Schema
-- ================================================================
-- 인증 정책 관리 및 사용자 인증 정보 저장을 위한 스키마
-- MFA (Multi-Factor Authentication) 통합을 위한 기반 테이블

-- ----------------------------------------------------------------
-- 1. authentication_policies
-- ----------------------------------------------------------------
-- 인증 정책 정의 (어떤 상황에서 어떤 인증 방법을 요구할지)
CREATE TABLE authentication_policies (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(200) NOT NULL UNIQUE,
    description TEXT,
    policy_order INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(16) NOT NULL DEFAULT 'DRAFT',
    trigger_type VARCHAR(32) NOT NULL,
    required_security_level VARCHAR(16),
    authentication_requirements TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP,
    updated_by BIGINT,

    CONSTRAINT chk_policy_status CHECK (status IN ('ACTIVE', 'INACTIVE', 'DRAFT')),
    CONSTRAINT chk_trigger_type CHECK (trigger_type IN ('LOGIN', 'REAUTHENTICATION', 'STEP_UP', 'SESSION_EXTENSION')),
    CONSTRAINT chk_security_level CHECK (required_security_level IN ('LOW', 'MEDIUM', 'HIGH') OR required_security_level IS NULL)
);

CREATE INDEX idx_auth_policies_status ON authentication_policies(status);
CREATE INDEX idx_auth_policies_order ON authentication_policies(policy_order);
CREATE INDEX idx_auth_policies_trigger ON authentication_policies(trigger_type, status);

COMMENT ON TABLE authentication_policies IS '인증 정책 - 어떤 상황에서 어떤 인증 방법을 요구할지 정의';
COMMENT ON COLUMN authentication_policies.name IS '정책 이름 (고유)';
COMMENT ON COLUMN authentication_policies.policy_order IS '정책 평가 순서 (낮을수록 먼저 평가)';
COMMENT ON COLUMN authentication_policies.status IS '정책 상태: ACTIVE(활성), INACTIVE(비활성), DRAFT(초안)';
COMMENT ON COLUMN authentication_policies.trigger_type IS '정책 트리거: LOGIN(로그인), REAUTHENTICATION(재인증), STEP_UP(Step-up), SESSION_EXTENSION(세션 연장)';
COMMENT ON COLUMN authentication_policies.required_security_level IS '요구되는 최소 보안 레벨 (이 레벨 이상일 때 정책 적용)';
COMMENT ON COLUMN authentication_policies.authentication_requirements IS 'JSON 형식의 인증 요구사항 (필수 인증 방법, 선택 인증 방법 등)';

-- ----------------------------------------------------------------
-- 2. authentication_policy_scopes
-- ----------------------------------------------------------------
-- 정책 적용 대상 (어떤 테넌트/그룹/사용자에게 정책을 적용할지)
CREATE TABLE authentication_policy_scopes (
    id BIGSERIAL PRIMARY KEY,
    policy_id BIGINT NOT NULL,
    scope_type VARCHAR(16) NOT NULL,
    scope_value VARCHAR(128) NOT NULL,
    scope_role VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by BIGINT NOT NULL,

    CONSTRAINT fk_policy_scope_policy FOREIGN KEY (policy_id)
        REFERENCES authentication_policies(id) ON DELETE CASCADE,
    CONSTRAINT chk_scope_type CHECK (scope_type IN ('TENANT', 'GROUP', 'USER', 'ROLE')),
    CONSTRAINT chk_scope_role CHECK (scope_role IN ('INCLUDE', 'EXCLUDE')),
    CONSTRAINT uq_policy_scope UNIQUE (policy_id, scope_type, scope_value)
);

CREATE INDEX idx_policy_scopes_policy ON authentication_policy_scopes(policy_id);
CREATE INDEX idx_policy_scopes_type_value ON authentication_policy_scopes(scope_type, scope_value);
CREATE INDEX idx_policy_scopes_lookup ON authentication_policy_scopes(policy_id, scope_type, scope_role);

COMMENT ON TABLE authentication_policy_scopes IS '정책 적용 범위 - 정책이 어느 테넌트/그룹/사용자에게 적용되는지 정의';
COMMENT ON COLUMN authentication_policy_scopes.scope_type IS '범위 타입: TENANT(테넌트), GROUP(그룹), USER(사용자), ROLE(역할)';
COMMENT ON COLUMN authentication_policy_scopes.scope_value IS '범위 값 (tenant_id, group_id, user_id 등)';
COMMENT ON COLUMN authentication_policy_scopes.scope_role IS '범위 역할: INCLUDE(포함), EXCLUDE(제외)';

-- ----------------------------------------------------------------
-- 3. user_authentication_credentials
-- ----------------------------------------------------------------
-- 사용자가 등록한 인증 정보 (TOTP 시크릿, Passkey 공개키 등)
CREATE TABLE user_authentication_credentials (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    method VARCHAR(32) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    label VARCHAR(100),
    credential_data TEXT,
    last_used_at TIMESTAMP,
    registered_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_auth_method CHECK (method IN ('PASSWORD', 'TOTP', 'PASSKEY', 'SECURITY_KEY', 'MAGIC_LINK', 'SMS_OTP'))
);

CREATE INDEX idx_user_creds_tenant_user ON user_authentication_credentials(tenant_id, user_id);
CREATE INDEX idx_user_creds_method ON user_authentication_credentials(tenant_id, user_id, method, enabled);
CREATE INDEX idx_user_creds_enabled ON user_authentication_credentials(enabled, method);

COMMENT ON TABLE user_authentication_credentials IS '사용자 인증 정보 - 사용자가 등록한 인증 방법 및 credential 저장';
COMMENT ON COLUMN user_authentication_credentials.method IS '인증 방법: PASSWORD, TOTP, PASSKEY, SECURITY_KEY, MAGIC_LINK, SMS_OTP';
COMMENT ON COLUMN user_authentication_credentials.enabled IS '인증 정보 활성화 여부';
COMMENT ON COLUMN user_authentication_credentials.label IS '사용자 정의 라벨 (예: "내 iPhone", "회사 노트북")';
COMMENT ON COLUMN user_authentication_credentials.credential_data IS 'JSON 형식의 credential 데이터 (TOTP: 암호화된 시크릿, Passkey: 공개키 등)';
COMMENT ON COLUMN user_authentication_credentials.last_used_at IS '마지막 사용 시각';

-- ----------------------------------------------------------------
-- 4. authentication_attempts
-- ----------------------------------------------------------------
-- 인증 시도 이력 (성공/실패 모두 기록, 감사 추적용)
CREATE TABLE authentication_attempts (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,
    method VARCHAR(32) NOT NULL,
    trigger_type VARCHAR(32) NOT NULL,
    success BOOLEAN NOT NULL,
    failure_reason VARCHAR(100),
    ip_address VARCHAR(45),
    user_agent VARCHAR(255),
    attempted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT chk_attempt_method CHECK (method IN ('PASSWORD', 'TOTP', 'PASSKEY', 'SECURITY_KEY', 'MAGIC_LINK', 'SMS_OTP')),
    CONSTRAINT chk_attempt_trigger CHECK (trigger_type IN ('LOGIN', 'REAUTHENTICATION', 'STEP_UP', 'SESSION_EXTENSION'))
);

CREATE INDEX idx_auth_attempts_tenant_user ON authentication_attempts(tenant_id, user_id, attempted_at DESC);
CREATE INDEX idx_auth_attempts_success ON authentication_attempts(success, attempted_at DESC);
CREATE INDEX idx_auth_attempts_method ON authentication_attempts(method, success);
CREATE INDEX idx_auth_attempts_cleanup ON authentication_attempts(attempted_at);

COMMENT ON TABLE authentication_attempts IS '인증 시도 이력 - 모든 인증 시도를 기록하여 감사 추적 및 보안 분석에 활용';
COMMENT ON COLUMN authentication_attempts.method IS '사용된 인증 방법';
COMMENT ON COLUMN authentication_attempts.trigger_type IS '인증 트리거: LOGIN, REAUTHENTICATION, STEP_UP, SESSION_EXTENSION';
COMMENT ON COLUMN authentication_attempts.success IS '인증 성공 여부';
COMMENT ON COLUMN authentication_attempts.failure_reason IS '실패 사유 (실패 시)';
COMMENT ON COLUMN authentication_attempts.ip_address IS '요청 IP 주소';
COMMENT ON COLUMN authentication_attempts.user_agent IS '요청 User-Agent';

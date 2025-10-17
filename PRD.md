# 각 스텝 별로 진행 결과 요약 및 보고 문서 docs/ 하위에 작성할 것
전체적인 코드의 고도화를 진행할 예정

테넌트 정보는 filter로 가져올 것이기 때문에 table에는 입력되지 않아도 됨 - session에만 표시할 수 있으면 됨
## 작업 내용

* Lombok을 최대한 활용해서 사용할 것
* record 객체를 활용해서 할 것

1. 중복된 코드 정리
2. 과하게 분리되어있는 코드 병합
3. 객체지향 설계 원칙(SOLID)에 맞는 코드로 작성
4. Layered Architecture 구조에 맞는 구조로 변경
5. 
```sql
-- =====================================================
-- Application Plane :  session_policies | 세션 정책
-- =====================================================
CREATE TABLE session_policies
(
    id                   BIGSERIAL PRIMARY KEY NOT NULL,
    name                 TEXT                  NOT NULL,
    description          TEXT,
    session_policy_order INTEGER               NOT NULL DEFAULT 1,
    status               TEXT                  NOT NULL DEFAULT 'ACTIVE',
    is_default           BOOLEAN               NOT NULL DEFAULT FALSE,

    created_at           TIMESTAMPTZ           NOT NULL,
    created_by           BIGINT                NOT NULL,
    updated_at           TIMESTAMPTZ           NOT NULL,
    updated_by           BIGINT                NOT NULL
);

CREATE UNIQUE INDEX uk_session_policies_name ON session_policies (name);


-- =====================================================
-- Application Plane :  session_policy_assignments | 세션 정책 할당
-- =====================================================

CREATE TABLE session_policy_assignments
(
    id         BIGSERIAL PRIMARY KEY NOT NULL,
    policy_id  BIGINT                NOT NULL,
    group_id   BIGINT                NOT NULL,

    created_at TIMESTAMPTZ           NOT NULL,
    created_by BIGINT                NOT NULL
);

-- =====================================================
-- Application Plane :  session_policy_rules | 세션 정책 규칙
-- =====================================================

CREATE TABLE session_policy_rules
(
    id                           BIGSERIAL PRIMARY KEY NOT NULL,
    policy_id                    BIGINT                NOT NULL,
    name                         TEXT                  NOT NULL,
    policy_rule_order            INTEGER               NOT NULL DEFAULT 1,
    status                       TEXT                  NOT NULL DEFAULT 'ACTIVE',

    -- 조건들 (JSONB로 유연하게 관리)
    conditions                   JSONB                 NOT NULL,

    -- 액션들
    access                       TEXT                  NOT NULL DEFAULT 'ALLOW',

    -- 세션 설정
    session_max_lifetime_minutes INTEGER,
    session_idle_timeout_minutes INTEGER,
    persistent_cookie            BOOLEAN               NOT NULL DEFAULT FALSE,

    -- 인증 요구사항
    mfa_required                 TEXT                  NOT NULL DEFAULT 'NOT_REQUIRED',
    mfa_frequency                TEXT,
    mfa_lifetime_minutes         INTEGER,

    created_at                   TIMESTAMPTZ           NOT NULL,
    created_by                   BIGINT                NOT NULL,
    updated_at                   TIMESTAMPTZ           NOT NULL,
    updated_by                   BIGINT                NOT NULL
);

-- =====================================================
-- Application Plane :  session_rule_exclusions | 세션 규칙 예외
-- =====================================================

CREATE TABLE session_rule_exclusions
(
    id         BIGSERIAL PRIMARY KEY NOT NULL,
    rule_id    BIGINT                NOT NULL,
    user_id    BIGINT                NOT NULL,

    created_at TIMESTAMPTZ           NOT NULL,
    created_by BIGINT                NOT NULL
);

ALTER TABLE session_policy_assignments
    ADD CONSTRAINT fk_session_policy_assignments_policy_id
        FOREIGN KEY (policy_id) REFERENCES session_policies (id);

ALTER TABLE session_policy_rules
    ADD CONSTRAINT fk_session_policy_rules_policy_id
        FOREIGN KEY (policy_id) REFERENCES session_policies (id);

ALTER TABLE session_rule_exclusions
    ADD CONSTRAINT fk_session_rule_exclusions_rule_id
        FOREIGN KEY (rule_id) REFERENCES session_policy_rules (id);
```
해당 SQL 파일로 Flyway 적용해서 Entity 작성 및 DDL에서 부족한 내용 추가 및 수정 (Index, Unique 미 적용 상태)

6. 테넌트 하위, 테넌트 + 그룹 하위 사용자 세션 만료 기능 추가
7. Risk 기반 보안 레벨 측정 후 특정 레벨 부터 재 인증 절차 거치는 기능. 재 인증시 사용할 수 있는 수단으로는 email, webauth, totp 가 있음 각 risk 단계 별로 거치는 인증을 다르게 해야함
   현재로서는 재 인증 가능한 수단 목록만 출력하는 기능으로 대체

---
# 이후에 추가할 내용 
```sql
-- =====================================================
-- Application Plane :  application_authentication_policy | 애플리케이션 인증 정책
-- =====================================================

CREATE TABLE application_authentication_policy
(
    id             BIGSERIAL PRIMARY KEY NOT NULL,
    application_id BIGINT                NOT NULL,
    policy_id      BIGINT                NOT NULL
);

CREATE UNIQUE INDEX uk_application_has_one_policy ON application_authentication_policy (application_id);



-- =====================================================
-- Application Plane :  authentication_rules | 인증 규칙
-- =====================================================

CREATE TABLE authentication_rules
(
    id             BIGSERIAL PRIMARY KEY NOT NULL,
    policy_id      BIGINT                NOT NULL,
    status         TEXT                  NOT NULL,
    access         TEXT                  NOT NULL,
    priority       INTEGER               NOT NULL DEFAULT 0,
    condition_json JSONB                 NOT NULL,

    created_at     TIMESTAMPTZ           NOT NULL,
    created_by     BIGINT                NOT NULL,
    updated_at     TIMESTAMPTZ           NOT NULL,
    updated_by     BIGINT                NOT NULL
);



-- =====================================================
-- Application Plane :  rule_conditions_target_groups | 규칙 조건 - 대상 그룹
-- =====================================================

CREATE TABLE rule_conditions_target_groups
(
    id         BIGSERIAL PRIMARY KEY NOT NULL,
    rule_id    BIGINT                NOT NULL,
    group_id   BIGINT                NOT NULL,
    kind       TEXT                  NOT NULL,
    created_at TIMESTAMPTZ           NOT NULL,
    created_by BIGINT                NOT NULL
);



-- =====================================================
-- Application Plane :  rule_conditions_target_users | 규칙 조건 - 대상 사용자
-- =====================================================

CREATE TABLE rule_conditions_target_users
(
    id         BIGSERIAL PRIMARY KEY NOT NULL,
    rule_id    BIGINT                NOT NULL,
    user_id    BIGINT                NOT NULL,
    kind       TEXT                  NOT NULL,
    created_at TIMESTAMPTZ           NOT NULL,
    created_by BIGINT                NOT NULL
);


-- =====================================================
-- Application Plane :  auth_steps | 인증 단계
-- =====================================================

CREATE TABLE auth_steps
(
    id              BIGSERIAL PRIMARY KEY NOT NULL,
    rule_id         BIGINT                NOT NULL,
    chain_order     INTEGER               NOT NULL,
    step_order      INTEGER               NOT NULL,

    -- 재인증 설정
    reauth_duration TEXT,

    -- 단계 조건
    operator_type   TEXT                  NOT NULL DEFAULT 'AND',

    k_required      INTEGER,

    created_at      TIMESTAMPTZ           NOT NULL,
    created_by      BIGINT                NOT NULL,
    updated_at      TIMESTAMPTZ           NOT NULL,
    updated_by      BIGINT                NOT NULL
);



-- =====================================================
-- Application Plane :  auth_step_methods | 인증 단계 방법
-- =====================================================

CREATE TABLE auth_step_methods
(
    id               BIGINT PRIMARY KEY NOT NULL,
    step_id          BIGINT             NOT NULL,
    authenticator_id BIGINT             NOT NULL,
    method_key       TEXT               NOT NULL,
    method_order     INTEGER            NOT NULL,
    options_json     JSONB,

    created_at       TIMESTAMPTZ        NOT NULL,
    created_by       BIGINT             NOT NULL,
    updated_at       TIMESTAMPTZ        NOT NULL,
    updated_by       BIGINT             NOT NULL
);

```
해당 내용으로 인증 정책 및 절차를 거칠 수 있는 기능을 추가해서
세션 만료 + risk 증가로 인해 재 인증을 해야할 시에 auth_step에 해당하는 내용으로 인증 절차 거치게할 예정



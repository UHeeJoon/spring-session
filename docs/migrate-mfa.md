# MFA 인증 시스템 통합 마이그레이션 계획서

## 목차
1. [개요](#개요)
2. [현재 상태 분석](#현재-상태-분석)
3. [통합 목표](#통합-목표)
4. [아키텍처 설계](#아키텍처-설계)
5. [구현 단계](#구현-단계)
6. [데이터베이스 스키마](#데이터베이스-스키마)
7. [API 설계](#api-설계)
8. [UI 설계](#ui-설계)
9. [테스트 계획](#테스트-계획)
10. [보안 고려사항](#보안-고려사항)

---

## 개요

### 프로젝트 배경
- **현재 프로젝트 (ss)**: Spring Security 기반 세션 관리 및 정책 엔진
  - Redis 세션 관리
  - 정책 기반 세션 제한 및 접근 제어
  - Security Level 기반 위험 평가
  - PostgreSQL 데이터 저장소

- **TOTP 프로젝트**: 패스워드리스 인증 시스템
  - TOTP (Time-based One-Time Password)
  - WebAuthn Passkey
  - Email Magic Link
  - JPA 사용자 관리

### 통합 목적
현재 프로젝트의 다음 시나리오에서 TOTP 프로젝트의 인증 방법을 활용:
1. **초기 로그인 인증**
2. **Risk 증가 시 재인증** (Security Level: MEDIUM → HIGH)
3. **세션 연장 시 추가 인증**
4. **민감한 작업 수행 시 Step-up 인증**

---

## 현재 상태 분석

### SS 프로젝트 (현재 세션 관리 시스템)

#### 주요 컴포넌트
```
/session-management (라이브러리 모듈)
├── policy/                     # 세션 정책 엔진
│   ├── domain/                # SessionPolicy, SessionPolicyRule
│   ├── application/           # SessionPolicyService
│   └── infrastructure/        # JPA/JDBC Repository
├── securitylevel/            # 위험 평가 시스템
│   ├── domain/               # SecurityLevel (LOW/MEDIUM/HIGH)
│   └── service/              # SecurityLevelService
└── session/                  # 세션 관리
    ├── ResilientSessionRepository  # Redis + JDBC Fallback
    └── AtomicSessionLimiter        # 세션 제한

/ (루트 모듈 - Web UI)
├── security/                 # Spring Security 설정
│   └── config/              # SecurityConfig
└── web/                     # Thymeleaf 컨트롤러
    ├── AuthController       # 로그인 처리
    └── PolicyAdminController
```

#### 현재 인증 흐름
1. 사용자 username/password 입력
2. Spring Security `UsernamePasswordAuthenticationFilter`
3. 세션 생성 (`TenantAuthenticationSuccessHandler`)
4. 정책 평가 및 세션 제한 적용 (`SessionPolicyFilter`)

#### 재인증 트리거
- IP 주소 변경 감지 → Security Level HIGH 상승
- Security Level HIGH → 재인증 필요 (현재 미구현)

### TOTP 프로젝트 (패스워드리스 인증 시스템)

#### 주요 컴포넌트
```
/totp
├── auth/                     # 매직 링크 인증
│   ├── service/             # MagicLinkService
│   └── web/                 # MagicLinkController
├── passkey/                 # WebAuthn Passkey
│   ├── service/            # PasskeyService
│   └── web/                # PasskeyController
├── totp/                    # TOTP 인증
│   ├── service/            # TotpService
│   └── web/                # TotpController
├── security/               # Spring Security 설정
└── user/                   # 사용자 관리
    └── UserAccount         # JPA 엔티티
```

#### 지원 인증 방법
1. **TOTP** (RFC 6238)
   - Google Authenticator 등 OTP 앱 연동
   - AES-256-GCM 암호화된 시크릿 저장
   - QR 코드 기반 등록

2. **WebAuthn Passkey**
   - Platform Authenticator (Touch ID, Windows Hello)
   - Roaming Authenticator (USB 보안 키)
   - 장치별 라벨 관리

3. **Email Magic Link**
   - JWT 기반 일회용 링크
   - 시간 제한 (기본 15분)
   - Redis 기반 상태 관리

#### 보안 특징
- 패스워드 불필요 (Passwordless)
- TOTP 시크릿 암호화 저장
- WebAuthn 표준 준수
- 캐시 방지 헤더 적용

---

## 통합 목표

### 기능 요구사항

#### 1. 인증 방법 통합
- [ ] TOTP 프로젝트의 3가지 인증 방법을 SS 프로젝트로 이전
- [ ] 기존 username/password 인증과 병행 사용 가능
- [ ] 사용자별 활성화된 인증 방법 관리

#### 2. 인증 정책 관리
- [ ] 어떤 인증 방법을 사용할지 정의하는 정책 엔진
- [ ] 정책 조건:
  - Security Level별 요구 인증 방법 (예: HIGH → TOTP + Passkey)
  - 시간대별 요구 인증 방법 (예: 업무 외 시간 → Magic Link)
  - 테넌트/그룹/사용자별 정책 적용
- [ ] 정책 우선순위 및 AND/OR 조합 지원

#### 3. 재인증 시나리오
- [ ] Security Level 상승 시 자동 재인증 요구
- [ ] 세션 연장 시 MFA 확인
- [ ] 민감한 작업 전 Step-up 인증

#### 4. 관리 UI
- [ ] 인증 정책 생성/수정/삭제 화면
- [ ] 사용자별 등록된 인증 방법 조회
- [ ] 인증 이력 및 통계 대시보드

### 비기능 요구사항
- **성능**: 인증 응답 시간 < 500ms
- **가용성**: Redis 장애 시 JDBC 기반 인증 Fallback
- **확장성**: 새로운 인증 방법 추가 용이
- **보안**: OWASP ASVS Level 2 준수

---

## 아키텍처 설계

### 모듈 구조

```
/session-management (기존)
├── policy/
├── securitylevel/
└── session/

/authentication-management (신규 모듈)
├── domain/
│   ├── AuthenticationPolicy
│   ├── AuthenticationMethod (TOTP, PASSKEY, MAGIC_LINK)
│   ├── UserAuthenticationCredential
│   └── AuthenticationAttempt
├── application/
│   ├── AuthenticationPolicyService
│   ├── AuthenticationService
│   └── MfaService
├── infrastructure/
│   ├── jpa/
│   └── redis/
└── api/
    └── AuthenticationPolicyApiController

/ (루트 모듈)
├── security/
│   └── config/
│       ├── SecurityConfig (업데이트)
│       └── MfaSecurityConfig (신규)
└── web/
    ├── AuthenticationPolicyController (신규 - Thymeleaf)
    ├── MfaController (신규 - Thymeleaf)
    └── UserCredentialController (신규 - Thymeleaf)
```

### 계층 구조 (DDD)

```
┌─────────────────────────────────────────────────────────────┐
│                    Presentation Layer                        │
│  - AuthenticationPolicyController (Thymeleaf UI)            │
│  - AuthenticationPolicyApiController (REST API)             │
│  - MfaController (인증 수행 UI)                             │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    Application Layer                         │
│  - AuthenticationPolicyService (정책 CRUD)                  │
│  - MfaService (인증 오케스트레이션)                        │
│  - TotpAuthenticator, PasskeyAuthenticator, ...            │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                      Domain Layer                            │
│  - AuthenticationPolicy (정책 도메인)                       │
│  - AuthenticationMethod (인증 방법 enum)                    │
│  - UserAuthenticationCredential (사용자 인증 정보)         │
│  - AuthenticationAttempt (인증 시도 이력)                   │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                  Infrastructure Layer                        │
│  - AuthenticationPolicyJpaRepository                        │
│  - UserCredentialJpaRepository                              │
│  - TotpSecretEncryptor (AES-256-GCM)                       │
│  - WebAuthnCredentialStore                                  │
└─────────────────────────────────────────────────────────────┘
```

### 통합 포인트

#### 1. Spring Security Filter Chain
```
HTTP Request
    ↓
[SecurityContextPersistenceFilter]
    ↓
[UsernamePasswordAuthenticationFilter] (1차 인증)
    ↓
[MfaAuthenticationFilter] (신규 - 2차 인증)
    ↓
[SessionPolicyFilter] (기존 - 정책 평가)
    ↓
[AuthorizationFilter]
    ↓
Controller
```

#### 2. 재인증 흐름
```
User Action
    ↓
[SecurityLevelService] → Risk 평가
    ↓
Security Level HIGH 감지
    ↓
[MfaService.requireReauthentication()]
    ↓
[AuthenticationPolicyService] → 정책 조회
    ↓
필요한 인증 방법 결정 (예: TOTP + PASSKEY)
    ↓
[MfaController] → 인증 화면 리다이렉트
    ↓
사용자 인증 수행
    ↓
[MfaService.verify()] → 검증
    ↓
Security Level 하향 조정
```

---

## 구현 단계

### Phase 1: 기반 작업 (1-2주)

#### Step 1.1: 모듈 생성
- [ ] `authentication-management` Gradle 모듈 생성
- [ ] `build.gradle` 설정 (JPA, Redis, WebAuthn4J 의존성)
- [ ] 패키지 구조 생성 (domain, application, infrastructure, api)

#### Step 1.2: 도메인 모델 설계
- [ ] `AuthenticationPolicy` 엔티티
  ```java
  @Entity
  public class AuthenticationPolicy {
      @Id @GeneratedValue
      private Long id;
      private String name;
      private Integer policyOrder;
      private PolicyStatus status;

      // 정책 적용 대상 (Scope)
      private PolicyScopeType scopeType;  // TENANT, GROUP, USER
      private String scopeValue;

      // 트리거 조건
      private AuthenticationTrigger trigger; // LOGIN, REAUTHENTICATION, STEP_UP
      private SecurityLevel requiredSecurityLevel; // LOW, MEDIUM, HIGH

      // 요구 인증 방법 (JSON)
      @Column(columnDefinition = "TEXT")
      private String authenticationRequirements; // JSON: { "methods": ["TOTP", "PASSKEY"], "operator": "AND" }

      // 감사
      private Instant createdAt;
      private Long createdBy;
  }
  ```

- [ ] `AuthenticationMethod` Enum
  ```java
  public enum AuthenticationMethod {
      PASSWORD("패스워드"),
      TOTP("TOTP (OTP 앱)"),
      PASSKEY("Passkey (생체인증)"),
      SECURITY_KEY("보안 키 (USB)"),
      MAGIC_LINK("이메일 매직 링크"),
      SMS_OTP("SMS OTP");

      private final String displayName;
  }
  ```

- [ ] `UserAuthenticationCredential` 엔티티
  ```java
  @Entity
  public class UserAuthenticationCredential {
      @Id @GeneratedValue
      private Long id;

      private String tenantId;
      private String userId;

      @Enumerated(EnumType.STRING)
      private AuthenticationMethod method;

      private Boolean enabled;
      private String label; // "내 iPhone", "회사 노트북"

      // Method별 데이터 (JSON)
      @Column(columnDefinition = "TEXT")
      private String credentialData;

      // 사용 이력
      private Instant lastUsedAt;
      private Instant registeredAt;
  }
  ```

#### Step 1.3: Flyway 마이그레이션
- [ ] `V9__create_authentication_policy_schema.sql`
  - `authentication_policies` 테이블
  - `authentication_policy_scopes` 테이블
  - `user_authentication_credentials` 테이블
  - `authentication_attempts` 테이블 (이력)

---

### Phase 2: 인증 방법 이전 (2-3주)

#### Step 2.1: TOTP 통합
- [ ] TOTP 프로젝트 코드 분석 및 추출
  - `TotpService` → `TotpAuthenticator`
  - `QrCodeService` → 재사용
- [ ] 암호화 서비스 이전
  - `TotpSecretEncryptor` (AES-256-GCM)
  - 환경 변수: `APP_AUTHENTICATION_CRYPTO_ENCRYPTION_KEY`
- [ ] TOTP 등록 API
  - `POST /api/auth/totp/setup` - QR 코드 생성
  - `POST /api/auth/totp/verify-setup` - 등록 완료
- [ ] TOTP 인증 API
  - `POST /api/auth/totp/verify` - 코드 검증

#### Step 2.2: Passkey 통합
- [ ] WebAuthn 라이브러리 의존성 추가
  ```gradle
  api 'com.webauthn4j:webauthn4j-core:0.29.6.RELEASE'
  ```
- [ ] Passkey 서비스 이전
  - `PasskeyService` → `PasskeyAuthenticator`
  - `WebAuthnCredentialRepository`
- [ ] Passkey 등록 API
  - `POST /api/auth/passkey/register/options` - 등록 시작
  - `POST /api/auth/passkey/register/finish` - 등록 완료
- [ ] Passkey 인증 API
  - `POST /api/auth/passkey/authenticate/options` - 인증 시작
  - `POST /api/auth/passkey/authenticate/finish` - 인증 완료

#### Step 2.3: Magic Link 통합
- [ ] JWT 기반 토큰 서비스 이전
  - `MagicLinkTokenService`
  - RSA 키 페어 관리 (Vault 또는 리소스 파일)
- [ ] Redis 상태 관리 이전
  - `MagicLinkRedisRepository`
- [ ] Email 발송 서비스
  - SMTP 설정 (`SmtpMagicLinkNotifier`)
  - 템플릿 엔진 연동
- [ ] Magic Link API
  - `POST /api/auth/magic-link/issue` - 링크 발급
  - `POST /api/auth/magic-link/verify` - 링크 검증

#### Step 2.4: 통합 인증 서비스
- [ ] `MfaService` 구현
  ```java
  @Service
  public class MfaService {
      // 사용 가능한 인증 방법 조회
      List<AuthenticationMethod> getAvailableMethods(String tenantId, String userId);

      // 인증 시작
      MfaChallenge initiate(String tenantId, String userId, AuthenticationMethod method);

      // 인증 검증
      MfaVerificationResult verify(String challengeId, String response);

      // 재인증 필요 여부 확인
      boolean requiresReauthentication(String sessionId);
  }
  ```

---

### Phase 3: 인증 정책 엔진 (2주)

#### Step 3.1: 정책 평가 서비스
- [ ] `AuthenticationPolicyService` 구현
  ```java
  @Service
  public class AuthenticationPolicyService {
      // 정책 조회 (우선순위 정렬)
      List<AuthenticationPolicy> findApplicablePolicies(
          String tenantId, String userId, List<String> groupIds,
          AuthenticationTrigger trigger, SecurityLevel securityLevel
      );

      // 정책 평가
      AuthenticationRequirement evaluate(PolicyEvaluationContext context);

      // 정책 CRUD
      AuthenticationPolicy create(AuthenticationPolicyCommand command);
      AuthenticationPolicy update(Long id, AuthenticationPolicyCommand command);
      void delete(Long id);
  }
  ```

- [ ] 정책 평가 로직
  - 스코프 매칭 (Tenant/Group/User)
  - 트리거 조건 확인
  - Security Level 체크
  - 우선순위 정렬
  - AND/OR 연산 처리

#### Step 3.2: 정책 캐싱
- [ ] Redis + Caffeine 2단계 캐시
  ```java
  @Cacheable(value = "authentication-policies", key = "#tenantId")
  List<AuthenticationPolicy> getActivePolicie(String tenantId);
  ```
- [ ] 정책 변경 시 캐시 무효화
  - Redis Pub/Sub 이용

#### Step 3.3: 재인증 통합
- [ ] `MfaAuthenticationFilter` 구현
  ```java
  public class MfaAuthenticationFilter extends OncePerRequestFilter {
      @Override
      protected void doFilterInternal(...) {
          if (mfaService.requiresReauthentication(sessionId)) {
              // 재인증 페이지로 리다이렉트
              response.sendRedirect("/mfa/reauthenticate");
              return;
          }
          chain.doFilter(request, response);
      }
  }
  ```

- [ ] Security Level 연동
  - `SecurityLevelService` → IP 변경 감지 시 MFA 트리거
  - 재인증 완료 후 Security Level 하향 조정

---

### Phase 4: REST API 구현 (1주)

#### Step 4.1: 인증 정책 API
- [ ] `AuthenticationPolicyApiController`
  ```java
  @RestController
  @RequestMapping("/api/authentication-policies")
  public class AuthenticationPolicyApiController {

      @GetMapping
      List<AuthenticationPolicyDto> listPolicies();

      @PostMapping
      AuthenticationPolicyDto createPolicy(@RequestBody CreatePolicyRequest request);

      @PutMapping("/{id}")
      AuthenticationPolicyDto updatePolicy(@PathVariable Long id, @RequestBody UpdatePolicyRequest request);

      @DeleteMapping("/{id}")
      void deletePolicy(@PathVariable Long id);

      @PostMapping("/{id}/test")
      PolicyTestResult testPolicy(@PathVariable Long id, @RequestBody PolicyTestRequest request);
  }
  ```

#### Step 4.2: 사용자 인증 방법 관리 API
- [ ] `UserCredentialApiController`
  ```java
  @RestController
  @RequestMapping("/api/users/{userId}/credentials")
  public class UserCredentialApiController {

      @GetMapping
      List<UserCredentialDto> listCredentials(@PathVariable String userId);

      @PostMapping
      UserCredentialDto registerCredential(@RequestBody RegisterCredentialRequest request);

      @DeleteMapping("/{credentialId}")
      void deleteCredential(@PathVariable Long credentialId);

      @PatchMapping("/{credentialId}/label")
      void updateLabel(@PathVariable Long credentialId, @RequestBody UpdateLabelRequest request);
  }
  ```

#### Step 4.3: MFA 인증 API
- [ ] `MfaApiController`
  ```java
  @RestController
  @RequestMapping("/api/mfa")
  public class MfaApiController {

      @GetMapping("/methods")
      List<AuthenticationMethod> getAvailableMethods();

      @PostMapping("/challenge")
      MfaChallengeDto initiate(@RequestBody MfaInitiateRequest request);

      @PostMapping("/verify")
      MfaVerificationResult verify(@RequestBody MfaVerifyRequest request);
  }
  ```

---

### Phase 5: Web UI 구현 (2주)

#### Step 5.1: 인증 정책 관리 화면
- [ ] Thymeleaf 템플릿
  - `/admin/authentication-policies` - 정책 목록
  - `/admin/authentication-policies/new` - 정책 생성
  - `/admin/authentication-policies/{id}/edit` - 정책 수정
  - `/admin/authentication-policies/{id}/test` - 정책 테스트

- [ ] `AuthenticationPolicyController`
  ```java
  @Controller
  @RequestMapping("/admin/authentication-policies")
  public class AuthenticationPolicyController {

      @GetMapping
      String listPolicies(Model model);

      @GetMapping("/new")
      String newPolicyForm(Model model);

      @PostMapping
      String createPolicy(@ModelAttribute CreatePolicyForm form);

      @GetMapping("/{id}/edit")
      String editPolicyForm(@PathVariable Long id, Model model);

      @PostMapping("/{id}")
      String updatePolicy(@PathVariable Long id, @ModelAttribute UpdatePolicyForm form);

      @PostMapping("/{id}/delete")
      String deletePolicy(@PathVariable Long id);
  }
  ```

#### Step 5.2: 사용자 인증 방법 관리 화면
- [ ] Thymeleaf 템플릿
  - `/account/credentials` - 내 인증 방법 관리
  - `/account/credentials/totp/setup` - TOTP 등록
  - `/account/credentials/passkey/setup` - Passkey 등록
  - `/account/credentials/magic-link/setup` - Magic Link 설정

- [ ] `UserCredentialController`
  ```java
  @Controller
  @RequestMapping("/account/credentials")
  public class UserCredentialController {

      @GetMapping
      String listCredentials(Model model);

      @GetMapping("/totp/setup")
      String totpSetupForm(Model model);

      @PostMapping("/totp/setup")
      String completeTotpSetup(@ModelAttribute TotpSetupForm form);

      // Passkey, Magic Link 동일 패턴
  }
  ```

#### Step 5.3: MFA 인증 화면
- [ ] Thymeleaf 템플릿
  - `/mfa/authenticate` - 인증 방법 선택
  - `/mfa/totp` - TOTP 입력
  - `/mfa/passkey` - Passkey 인증 (JavaScript)
  - `/mfa/magic-link/sent` - Magic Link 발송 확인
  - `/mfa/magic-link/verify` - Magic Link 검증

- [ ] `MfaController`
  ```java
  @Controller
  @RequestMapping("/mfa")
  public class MfaController {

      @GetMapping("/authenticate")
      String selectMethod(Model model);

      @GetMapping("/totp")
      String totpForm(Model model);

      @PostMapping("/totp")
      String verifyTotp(@ModelAttribute TotpVerifyForm form);

      @GetMapping("/passkey")
      String passkeyForm(Model model);

      // Magic Link 동일 패턴
  }
  ```

#### Step 5.4: JavaScript 인증 로직
- [ ] `/static/js/mfa.js`
  - TOTP 코드 입력 검증
  - Passkey 인증 흐름 (WebAuthn API)
  - Magic Link 상태 폴링
  - 에러 핸들링

- [ ] TOTP 프로젝트의 `passkey.js` 재사용
  - 캐시 방지 로직
  - AbortController 중복 요청 방지
  - 에러 메시지 표시

---

### Phase 6: 통합 테스트 및 배포 (1주)

#### Step 6.1: 통합 테스트
- [ ] 인증 시나리오 테스트
  - 로그인 시 TOTP 인증
  - IP 변경 감지 → 재인증 (Passkey)
  - 세션 연장 시 Magic Link 인증

- [ ] 정책 평가 테스트
  - 우선순위 정렬 확인
  - AND/OR 연산 검증
  - Security Level별 정책 적용

- [ ] Fallback 테스트
  - Redis 장애 시 JDBC 인증
  - SMTP 장애 시 Magic Link 실패 처리

#### Step 6.2: 성능 테스트
- [ ] JMeter 시나리오
  - 동시 인증 요청 1000건
  - 정책 평가 응답 시간 < 100ms
  - 인증 검증 응답 시간 < 500ms

#### Step 6.3: 보안 검토
- [ ] OWASP Top 10 체크리스트
- [ ] TOTP 시크릿 암호화 확인
- [ ] WebAuthn 챌린지 재사용 방지
- [ ] Magic Link 토큰 만료 확인
- [ ] Rate Limiting 적용

#### Step 6.4: 문서화
- [ ] API 문서 (Swagger/OpenAPI)
- [ ] 관리자 매뉴얼
- [ ] 사용자 가이드
- [ ] 운영 가이드 (모니터링, 알람)

---

## 데이터베이스 스키마

### V9__create_authentication_policy_schema.sql

```sql
-- 인증 정책 테이블
CREATE TABLE authentication_policies (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR(200) NOT NULL,
    description TEXT,
    policy_order INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',

    -- 트리거 조건
    trigger_type VARCHAR(32) NOT NULL, -- LOGIN, REAUTHENTICATION, STEP_UP, SESSION_EXTENSION
    required_security_level VARCHAR(16), -- LOW, MEDIUM, HIGH

    -- 요구 인증 방법 (JSON)
    authentication_requirements TEXT NOT NULL,
    -- 예: {"methods": ["TOTP", "PASSKEY"], "operator": "AND"}

    -- 감사
    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    updated_by BIGINT NOT NULL,

    CONSTRAINT uk_authentication_policies_name UNIQUE (name)
);

CREATE INDEX idx_authentication_policies_order
    ON authentication_policies (policy_order, status);

-- 인증 정책 적용 대상 (Scope)
CREATE TABLE authentication_policy_scopes (
    id BIGSERIAL PRIMARY KEY,
    policy_id BIGINT NOT NULL,
    scope_type VARCHAR(16) NOT NULL, -- TENANT, GROUP, USER
    scope_value VARCHAR(128) NOT NULL,
    scope_role VARCHAR(16) NOT NULL, -- INCLUDE, EXCLUDE

    created_at TIMESTAMP NOT NULL,
    created_by BIGINT NOT NULL,

    CONSTRAINT fk_auth_policy_scopes_policy
        FOREIGN KEY (policy_id) REFERENCES authentication_policies (id) ON DELETE CASCADE
);

CREATE INDEX idx_auth_policy_scopes_policy
    ON authentication_policy_scopes (policy_id);
CREATE INDEX idx_auth_policy_scopes_scope
    ON authentication_policy_scopes (scope_type, scope_value);

-- 사용자 인증 정보
CREATE TABLE user_authentication_credentials (
    id BIGSERIAL PRIMARY KEY,
    tenant_id VARCHAR(64) NOT NULL,
    user_id VARCHAR(64) NOT NULL,

    method VARCHAR(32) NOT NULL, -- TOTP, PASSKEY, SECURITY_KEY, MAGIC_LINK
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    label VARCHAR(100), -- "내 iPhone", "회사 노트북"

    -- 인증 방법별 데이터 (JSON, 암호화됨)
    credential_data TEXT,

    -- 사용 이력
    last_used_at TIMESTAMP,
    registered_at TIMESTAMP NOT NULL,

    PRIMARY KEY (tenant_id, user_id, id)
);

CREATE INDEX idx_user_auth_credentials_user
    ON user_authentication_credentials (tenant_id, user_id);
CREATE INDEX idx_user_auth_credentials_method
    ON user_authentication_credentials (method, enabled);

-- 인증 시도 이력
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

    attempted_at TIMESTAMP NOT NULL
);

CREATE INDEX idx_auth_attempts_user
    ON authentication_attempts (tenant_id, user_id, attempted_at);
CREATE INDEX idx_auth_attempts_success
    ON authentication_attempts (success, attempted_at);
```

---

## API 설계

### 인증 정책 관리 API

#### 1. 정책 목록 조회
```http
GET /api/authentication-policies
```

**Response:**
```json
{
  "policies": [
    {
      "id": 1,
      "name": "고위험 사용자 재인증",
      "description": "Security Level HIGH 시 TOTP + Passkey 요구",
      "order": 100,
      "status": "ACTIVE",
      "trigger": {
        "type": "REAUTHENTICATION",
        "requiredSecurityLevel": "HIGH"
      },
      "requirements": {
        "methods": ["TOTP", "PASSKEY"],
        "operator": "AND"
      },
      "scopes": [
        {"type": "TENANT", "value": "tenant1", "role": "INCLUDE"}
      ],
      "createdAt": "2025-01-15T10:30:00Z"
    }
  ]
}
```

#### 2. 정책 생성
```http
POST /api/authentication-policies
Content-Type: application/json

{
  "name": "야간 로그인 보안 강화",
  "description": "20시-06시 로그인 시 Magic Link 추가 요구",
  "order": 200,
  "trigger": {
    "type": "LOGIN",
    "timeWindow": {"start": "20:00", "end": "06:00", "zone": "Asia/Seoul"}
  },
  "requirements": {
    "methods": ["PASSWORD", "MAGIC_LINK"],
    "operator": "AND"
  },
  "scopes": [
    {"type": "TENANT", "value": "tenant1", "role": "INCLUDE"}
  ]
}
```

#### 3. 정책 테스트
```http
POST /api/authentication-policies/{id}/test
Content-Type: application/json

{
  "tenantId": "tenant1",
  "userId": "user123",
  "groupIds": ["group1"],
  "trigger": "REAUTHENTICATION",
  "securityLevel": "HIGH",
  "timestamp": "2025-01-15T22:30:00Z"
}
```

**Response:**
```json
{
  "matched": true,
  "policy": {
    "id": 1,
    "name": "고위험 사용자 재인증"
  },
  "requirements": {
    "methods": ["TOTP", "PASSKEY"],
    "operator": "AND"
  }
}
```

### MFA 인증 API

#### 1. 인증 시작 (Challenge)
```http
POST /api/mfa/challenge
Content-Type: application/json

{
  "method": "TOTP"
}
```

**Response:**
```json
{
  "challengeId": "ch_abc123",
  "method": "TOTP",
  "expiresAt": "2025-01-15T10:35:00Z"
}
```

#### 2. 인증 검증
```http
POST /api/mfa/verify
Content-Type: application/json

{
  "challengeId": "ch_abc123",
  "method": "TOTP",
  "code": "123456"
}
```

**Response:**
```json
{
  "success": true,
  "sessionExtended": true,
  "validUntil": "2025-01-15T11:00:00Z"
}
```

---

## UI 설계

### 인증 정책 관리 화면

#### 1. 정책 목록 화면 (`/admin/authentication-policies`)
```
┌─────────────────────────────────────────────────────────────┐
│ 인증 정책 관리                           [+ 새 정책 생성]    │
├─────────────────────────────────────────────────────────────┤
│                                                               │
│ 검색: [_______________]  상태: [전체 ▼]  [검색]             │
│                                                               │
│ ┌─────┬─────────────────────┬──────┬────────┬────────────┐ │
│ │순서 │ 정책명              │ 상태 │ 트리거 │ 작업       │ │
│ ├─────┼─────────────────────┼──────┼────────┼────────────┤ │
│ │ 100 │ 고위험 사용자 재인증│활성  │재인증  │[수정][삭제]│ │
│ │ 200 │ 야간 로그인 보안강화│활성  │로그인  │[수정][삭제]│ │
│ │ 300 │ 관리자 Step-up 인증 │비활성│Step-up │[수정][삭제]│ │
│ └─────┴─────────────────────┴──────┴────────┴────────────┘ │
│                                                               │
│ 총 3개 정책                                [1] 2 3 다음 >   │
└─────────────────────────────────────────────────────────────┘
```

#### 2. 정책 생성/수정 화면 (`/admin/authentication-policies/new`)
```
┌─────────────────────────────────────────────────────────────┐
│ 인증 정책 생성                                    [취소][저장]│
├─────────────────────────────────────────────────────────────┤
│                                                               │
│ 기본 정보                                                     │
│ ┌───────────────────────────────────────────────────────┐   │
│ │ 정책명: [_____________________________________]         │   │
│ │ 설명:   [_____________________________________]         │   │
│ │         [_____________________________________]         │   │
│ │ 우선순위: [___] (낮을수록 먼저 평가)                  │   │
│ │ 상태: ○ 활성  ○ 비활성                                │   │
│ └───────────────────────────────────────────────────────┘   │
│                                                               │
│ 적용 대상 (Scope)                                            │
│ ┌───────────────────────────────────────────────────────┐   │
│ │ 타입: ○ 테넌트  ○ 그룹  ○ 사용자                     │   │
│ │ 값:   [_____________________________________]         │   │
│ │ 역할: ○ 포함    ○ 제외                                │   │
│ │                                       [+ 대상 추가]   │   │
│ └───────────────────────────────────────────────────────┘   │
│                                                               │
│ 트리거 조건                                                  │
│ ┌───────────────────────────────────────────────────────┐   │
│ │ 트리거: [로그인 ▼]                                    │   │
│ │ 보안 레벨: [HIGH ▼] 이상 시                           │   │
│ │ 시간대: [__:__] ~ [__:__] (선택사항)                  │   │
│ └───────────────────────────────────────────────────────┘   │
│                                                               │
│ 요구 인증 방법                                               │
│ ┌───────────────────────────────────────────────────────┐   │
│ │ ☑ TOTP (OTP 앱)                                       │   │
│ │ ☑ Passkey (생체인증)                                  │   │
│ │ ☐ 보안 키 (USB)                                       │   │
│ │ ☐ 이메일 매직 링크                                    │   │
│ │                                                         │   │
│ │ 연산자: ○ AND (모두 필요)  ○ OR (하나만 필요)         │   │
│ └───────────────────────────────────────────────────────┘   │
│                                                               │
│                                              [테스트][저장]  │
└─────────────────────────────────────────────────────────────┘
```

#### 3. MFA 인증 화면 (`/mfa/authenticate`)
```
┌─────────────────────────────────────────────────────────────┐
│                      추가 인증이 필요합니다                  │
├─────────────────────────────────────────────────────────────┤
│                                                               │
│  보안을 위해 다음 방법 중 하나로 인증해 주세요:             │
│                                                               │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  📱 TOTP (OTP 앱)                      [선택하기]   │    │
│  │  Google Authenticator 등의 앱에서 6자리 코드 입력   │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                               │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  🔐 Passkey (생체인증)                 [선택하기]   │    │
│  │  지문, 얼굴, PIN 등으로 빠르게 인증                 │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                               │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  📧 이메일 매직 링크                   [선택하기]   │    │
│  │  이메일로 발송된 링크를 클릭하여 인증               │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                               │
│                                        [나중에]  [로그아웃]  │
└─────────────────────────────────────────────────────────────┘
```

---

## 테스트 계획

### 단위 테스트

#### 1. 도메인 로직 테스트
```java
@Test
void shouldMatchPolicyByScope() {
    // given
    AuthenticationPolicy policy = AuthenticationPolicy.create(...)
        .withScope(PolicyScopeType.TENANT, "tenant1", ScopeRole.INCLUDE);

    PolicyEvaluationContext context = PolicyEvaluationContext.builder()
        .tenantId("tenant1")
        .userId("user123")
        .build();

    // when
    boolean matches = policy.appliesTo(context);

    // then
    assertThat(matches).isTrue();
}
```

#### 2. 인증 방법 테스트
```java
@Test
void shouldVerifyValidTotpCode() {
    // given
    String secret = "JBSWY3DPEHPK3PXP";
    TotpAuthenticator authenticator = new TotpAuthenticator(secret);

    // when
    boolean valid = authenticator.verify("123456"); // 현재 시각 기준 코드

    // then
    assertThat(valid).isTrue();
}
```

### 통합 테스트

#### 1. 정책 평가 통합 테스트
```java
@SpringBootTest
@Transactional
class AuthenticationPolicyServiceIntegrationTest {

    @Autowired
    AuthenticationPolicyService service;

    @Test
    void shouldEvaluatePolicyWithHighSecurityLevel() {
        // given
        createPolicy("고위험 재인증", SecurityLevel.HIGH,
            List.of(AuthenticationMethod.TOTP, AuthenticationMethod.PASSKEY));

        PolicyEvaluationContext context = PolicyEvaluationContext.builder()
            .tenantId("tenant1")
            .userId("user123")
            .trigger(AuthenticationTrigger.REAUTHENTICATION)
            .securityLevel(SecurityLevel.HIGH)
            .build();

        // when
        AuthenticationRequirement requirement = service.evaluate(context);

        // then
        assertThat(requirement.getMethods())
            .containsExactlyInAnyOrder(
                AuthenticationMethod.TOTP,
                AuthenticationMethod.PASSKEY
            );
        assertThat(requirement.getOperator()).isEqualTo(Operator.AND);
    }
}
```

#### 2. MFA 인증 E2E 테스트
```java
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class MfaAuthenticationFlowTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    @WithMockUser(username = "user123")
    void shouldCompleteTotpAuthentication() throws Exception {
        // 1. Challenge 생성
        MvcResult challengeResult = mockMvc.perform(
            post("/api/mfa/challenge")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"method\": \"TOTP\"}")
        )
        .andExpect(status().isOk())
        .andReturn();

        String challengeId = JsonPath.read(
            challengeResult.getResponse().getContentAsString(),
            "$.challengeId"
        );

        // 2. TOTP 코드 생성 (테스트용)
        String totpCode = generateTestTotpCode("user123");

        // 3. 인증 검증
        mockMvc.perform(
            post("/api/mfa/verify")
                .contentType(MediaType.APPLICATION_JSON)
                .content(String.format(
                    "{\"challengeId\": \"%s\", \"method\": \"TOTP\", \"code\": \"%s\"}",
                    challengeId, totpCode
                ))
        )
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.success").value(true));
    }
}
```

### 성능 테스트

#### JMeter 시나리오
```xml
<ThreadGroup>
  <numThreads>100</numThreads>
  <rampTime>10</rampTime>
  <loops>10</loops>

  <HTTPSamplerProxy>
    <path>/api/mfa/challenge</path>
    <method>POST</method>
    <assertionResponseTime>500</assertionResponseTime>
  </HTTPSamplerProxy>

  <HTTPSamplerProxy>
    <path>/api/mfa/verify</path>
    <method>POST</method>
    <assertionResponseTime>500</assertionResponseTime>
  </HTTPSamplerProxy>
</ThreadGroup>
```

**목표 지표:**
- 동시 사용자 100명
- 평균 응답 시간 < 500ms
- 에러율 < 1%
- TPS > 200

---

## 보안 고려사항

### 1. TOTP 시크릿 보안
- **암호화 저장**: AES-256-GCM으로 암호화 후 DB 저장
- **키 관리**: 암호화 키는 환경 변수 또는 Vault에서 관리
- **메모리 보안**: 복호화된 시크릿은 검증 후 즉시 폐기
- **Backup 코드**: TOTP 등록 시 일회용 백업 코드 8개 생성 (암호화 저장)

```java
@Service
public class TotpSecretEncryptor {
    private final SecretKey encryptionKey;

    public String encrypt(String plaintext) {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = new byte[12];
        SecureRandom.getInstanceStrong().nextBytes(iv);
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, spec);
        byte[] encrypted = cipher.doFinal(plaintext.getBytes(UTF_8));
        return Base64.encode(iv) + ":" + Base64.encode(encrypted);
    }
}
```

### 2. WebAuthn 보안
- **Challenge 재사용 방지**: 각 인증 시도마다 새로운 challenge 생성
- **Origin 검증**: `rpId`와 요청 origin 일치 확인
- **Signature 카운터**: Replay 공격 방지
- **User Handle**: UUID 사용, 개인정보 미포함

```java
@Service
public class PasskeyAuthenticator {

    public PublicKeyCredentialCreationOptions createRegistrationOptions(String userId) {
        byte[] challenge = new byte[32];
        secureRandom.nextBytes(challenge);

        // Redis에 5분간 저장
        redisTemplate.opsForValue().set(
            "passkey:challenge:" + sessionId,
            Base64.encode(challenge),
            Duration.ofMinutes(5)
        );

        return PublicKeyCredentialCreationOptions.builder()
            .rp(RelyingPartyIdentity.builder()
                .id("example.com")
                .name("Example Corp")
                .build())
            .user(UserIdentity.builder()
                .id(generateUserHandle(userId)) // UUID
                .name(userId)
                .displayName(getUserDisplayName(userId))
                .build())
            .challenge(challenge)
            .build();
    }
}
```

### 3. Magic Link 보안
- **JWT 서명**: RS256 알고리즘으로 서명
- **짧은 만료 시간**: 기본 15분
- **일회용**: 사용 후 즉시 무효화 (Redis 블랙리스트)
- **Rate Limiting**: IP당 1시간 5회 제한

```java
@Service
public class MagicLinkTokenService {

    public String issueToken(String userId, String email) {
        String jti = UUID.randomUUID().toString();

        // Redis에 발급 기록
        redisTemplate.opsForValue().set(
            "magic-link:issued:" + jti,
            "pending",
            Duration.ofMinutes(15)
        );

        return JWT.create()
            .withIssuer("auth.example.com")
            .withSubject(userId)
            .withClaim("email", email)
            .withJWTId(jti)
            .withExpiresAt(Date.from(Instant.now().plus(15, ChronoUnit.MINUTES)))
            .sign(Algorithm.RSA256(privateKey));
    }

    public boolean consumeToken(String token) {
        DecodedJWT jwt = verifyToken(token);
        String jti = jwt.getId();

        // 이미 사용되었는지 확인
        String status = redisTemplate.opsForValue().get("magic-link:issued:" + jti);
        if (!"pending".equals(status)) {
            throw new MagicLinkException("Token already consumed");
        }

        // 사용 처리
        redisTemplate.opsForValue().set(
            "magic-link:issued:" + jti,
            "consumed",
            Duration.ofHours(1)
        );

        return true;
    }
}
```

### 4. 인증 시도 제한
- **실패 횟수 제한**: 5회 실패 시 15분 잠금
- **IP 기반 Rate Limiting**: Bucket4j 사용
- **계정 잠금**: 연속 10회 실패 시 관리자 해제 필요

```java
@Service
public class MfaRateLimiter {

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    public boolean allowAuthentication(String userId, String ipAddress) {
        String key = userId + ":" + ipAddress;
        Bucket bucket = buckets.computeIfAbsent(key, k ->
            Bucket.builder()
                .addLimit(Bandwidth.simple(5, Duration.ofMinutes(15)))
                .build()
        );

        return bucket.tryConsume(1);
    }
}
```

### 5. 감사 로깅
- **모든 인증 시도 기록**: 성공/실패 여부, IP, User-Agent
- **정책 변경 이력**: 누가, 언제, 무엇을 변경했는지
- **민감 정보 마스킹**: 로그에 TOTP 코드, JWT 토큰 미기록

```java
@Aspect
@Component
public class AuthenticationAuditAspect {

    @AfterReturning(pointcut = "execution(* MfaService.verify(..))", returning = "result")
    public void auditAuthentication(JoinPoint joinPoint, MfaVerificationResult result) {
        Object[] args = joinPoint.getArgs();
        String challengeId = (String) args[0];

        AuthenticationAttempt attempt = AuthenticationAttempt.builder()
            .tenantId(getCurrentTenantId())
            .userId(getCurrentUserId())
            .method(result.getMethod())
            .trigger(AuthenticationTrigger.REAUTHENTICATION)
            .success(result.isSuccess())
            .failureReason(result.getFailureReason())
            .ipAddress(getClientIp())
            .userAgent(getUserAgent())
            .attemptedAt(Instant.now())
            .build();

        authenticationAttemptRepository.save(attempt);
    }
}
```

---

## 마일스톤 및 일정

| Phase | 작업 내용 | 기간 | 담당자 | 상태 |
|-------|----------|------|--------|------|
| Phase 1 | 기반 작업 (모듈 생성, 도메인 설계) | 1-2주 | - | Pending |
| Phase 2 | 인증 방법 이전 (TOTP, Passkey, Magic Link) | 2-3주 | - | Pending |
| Phase 3 | 인증 정책 엔진 구현 | 2주 | - | Pending |
| Phase 4 | REST API 구현 | 1주 | - | Pending |
| Phase 5 | Web UI 구현 (Thymeleaf) | 2주 | - | Pending |
| Phase 6 | 통합 테스트 및 배포 | 1주 | - | Pending |

**총 예상 기간**: 9-11주

---

## 리스크 및 대응 방안

| 리스크 | 영향 | 확률 | 대응 방안 |
|--------|------|------|----------|
| TOTP 프로젝트 코드 의존성 충돌 | High | Medium | 점진적 마이그레이션, 네임스페이스 분리 |
| WebAuthn 브라우저 호환성 문제 | Medium | Low | Polyfill 적용, 브라우저별 테스트 |
| 정책 평가 성능 저하 | High | Medium | 캐싱 전략 강화, 인덱스 최적화 |
| Redis 장애 시 인증 불가 | High | Low | JDBC Fallback 구현 |
| 사용자 마이그레이션 복잡도 | Medium | High | 단계적 롤아웃, 기존 인증 병행 |

---

## 후속 작업

### Phase 7: 고도화 (선택 사항)
- [ ] SMS OTP 추가
- [ ] 생체인증 (지문, 안면 인식) 모바일 SDK
- [ ] 인증 정책 A/B 테스트
- [ ] AI 기반 이상 행위 탐지
- [ ] SSO 연동 (SAML, OAuth2)

### Phase 8: 모니터링 및 운영
- [ ] Prometheus 메트릭 수집
  - 인증 성공/실패율
  - 인증 방법별 사용 비율
  - 정책 평가 시간
- [ ] Grafana 대시보드
- [ ] 알람 설정
  - 인증 실패율 급증
  - Redis 장애
  - 정책 평가 시간 초과

---

## 참고 자료

- [TOTP RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)
- [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [Spring Security Multi-Factor Authentication](https://docs.spring.io/spring-security/reference/servlet/authentication/mfa.html)
- [WebAuthn4J Documentation](https://webauthn4j.github.io/webauthn4j/en/)

---

## 문서 버전 관리

| 버전 | 날짜 | 작성자 | 변경 사항 |
|------|------|--------|----------|
| 1.0 | 2025-10-19 | Claude | 초안 작성 |


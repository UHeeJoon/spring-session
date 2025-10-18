# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

A multi-tenant Spring Boot application implementing session-based access control with dynamic policy evaluation, security level tracking, and Redis-backed session management. The system enforces tenant-isolated session policies with configurable rules based on conditions (time windows, IP ranges, locations), manages user security risk levels, and provides administrative session control.

## Build & Development Commands

### Local Development
```bash
# Start infrastructure (MySQL on port 3307, Redis on port 6379)
docker compose up -d

# Run application (listens on port 8080)
./gradlew bootRun

# Build project
./gradlew build

# Run all tests
./gradlew test

# Run tests for specific module
./gradlew :session-management:test
```

### Database Management
- **Flyway**: Migrations in `session-management/src/main/resources/db/migration/`
- **Schema management**: `ddl-auto: none` - schema controlled by Flyway only
- **Connection**: MySQL at `127.0.0.1:3307/session_test` (user: root/root)

## Architecture

### Multi-Module Structure
```
/                           # Root application module (web UI, controllers)
├── build.gradle            # Main app dependencies (Thymeleaf, MySQL driver)
└── session-management/     # Reusable library module
    ├── build.gradle        # Core dependencies (JPA, Redis Session, Security)
    └── src/main/java/multitenant/security/
```

The `session-management` module is a Java library (`bootJar.enabled = false`) providing:
- Session policy domain and evaluation engine
- Security level calculation based on user events
- Spring Session Redis configuration with UUID session IDs
- Auto-configuration via `SessionManagementAutoConfiguration`

The root module consumes this library and adds web UI (Thymeleaf templates, controllers).

### Layered Architecture (DDD-inspired)

#### Domain Layer (`*.domain`)
- **Entities**: `SessionPolicy`, `SessionPolicyRule`, `SessionPolicyScope` (JPA with Lombok)
- **Value Objects**: `SessionLimitSettings`, `PolicyEvaluationContext`
- **Enums**: `PolicyStatus`, `PolicyEffect`, `PolicyConditionType`, `PolicyScopeType`, `SecurityLevel`
- Domain objects are JPA entities with business logic methods (`create()`, `update()`, `toggleStatus()`)

#### Application Layer (`*.application`)
- **Services**: `SessionPolicyService` (evaluates policies against context), `PolicyAdminService` (CRUD), `SecurityLevelService` (risk calculation)
- **DTOs**: `PolicyEvaluationResult`, `PolicyTestOutcome`, `SessionPolicyScopeCommand`
- Services orchestrate domain logic and delegate to repositories

#### Infrastructure Layer (`*.infrastructure`)
- **JPA Repositories**: `SessionPolicyJpaRepository` extends `JpaRepository`
- **JDBC Repositories**: `SessionPolicyScopeBulkRepository` for batch operations
- **Condition Evaluators**: Strategy pattern implementations (`TimeWindowConditionEvaluator`, `IpRangeConditionEvaluator`, etc.)

#### API/Presentation Layer (`*.api`, `*.web`)
- **REST Controllers**: `SessionPolicyApiController`, `SessionInvalidationApiController` (in `session-management`)
- **Web Controllers**: `PolicyAdminController`, `SessionAdminController`, `AuthController` (in root module)
- **DTOs**: Request/Response objects separate from domain models

### Key Design Patterns

1. **Strategy Pattern**: `PolicyConditionEvaluator` interface with type-specific implementations injected into `SessionPolicyService`
2. **Repository Pattern**: JPA and JDBC repositories abstract data access
3. **Service Layer**: Application services coordinate use cases, domain entities handle business rules
4. **Auto-Configuration**: `SessionManagementAutoConfiguration` for Spring Boot starter behavior

## Core Domain Concepts

### Session Policy Evaluation Flow
1. **Context Creation**: Extract `tenantId`, `userId`, `groupIds`, `ipAddress`, `timestamp` from request
2. **Policy Matching**: Find active policies where assignments (tenant/group/user scopes) match context
3. **Rule Evaluation**: For each matching policy, evaluate rules in order using condition evaluators
4. **Result**: First matching rule returns `ALLOW`/`DENY` with `SessionLimitSettings` (max sessions, idle timeout, lifetime)

### Policy Scope Types (`PolicyScopeType`)
- `TENANT`: Policy applies to entire tenant
- `GROUP`: Policy applies to specific groups within tenant
- `USER`: Policy applies to individual users
- `ROLE`: Policy applies to roles (future enhancement)

Assignments can be **inclusive** (must match) or **exclusive** (must not match). Evaluation logic in `SessionPolicyService.appliesToContext()`.

### Security Level System
- **Risk Scoring**: User actions (`LOGIN_FAILURE`, `PASSWORD_RESET`, `SUSPICIOUS_IP`, `DEVICE_CHANGE`) trigger security level increases
- **TTL-based**: Each event has a configured severity (`LOW`/`MEDIUM`/`HIGH`) and TTL (e.g., `PT30M`)
- **Score Accumulation**: Events add to cumulative score; thresholds: 15+ = HIGH, 5-14 = MEDIUM, 0-4 = LOW
- **Re-authentication**: High security levels require additional authentication methods (email/webauthn/TOTP) - currently returns list of required methods
- **Storage**: `UserSecurityState` (current level), `UserSecurityEvent` (event history) in MySQL

### Session Management
- **Redis-backed**: Spring Session with `RedisIndexedSessionRepository`
- **Namespace**: `octatco:sso` for tenant isolation
- **Session Limits**: Enforced per-user via `SessionLimitSupport` - oldest sessions expired when max exceeded
- **Session ID Rotation**: UUID-based generation via `SessionIdGenerator`
- **Admin Expiration**: Bulk expiration APIs for tenant/group/user scopes

## Configuration

### Key Application Properties (`application.yml`)
```yaml
spring.session.redis.namespace: octatco:sso          # Tenant isolation prefix
spring.jpa.hibernate.ddl-auto: none                  # Flyway controls schema
spring.flyway.locations: classpath:db/migration      # Migration scripts location
security.level.retention-events: 20                  # Max events per user
security.level.retention-window: PT6H                # Event cleanup window
security.level.policies.{EVENT_TYPE}:
  level: HIGH                                         # Risk severity
  ttl: PT1H                                           # Event expiration
```

### Redis Session Configuration (`MultiTenantSessionConfig`)
- Default `maxInactiveInterval`: 1800 seconds (30 minutes)
- Flush mode: `IMMEDIATE` (write-through)
- Session ID generator: `UUID.randomUUID().toString()`

### Caching Strategy (`CacheConfig`)
- **Policy Cache**: Redis + Caffeine two-level cache for policy snapshots
- **Cache Key**: `"session-policies:snapshot"`
- **Eviction Endpoint**: `POST /admin/cache/policies/evict`

## Testing Approach

### Test Structure
- **Unit Tests**: `*Tests.java` (e.g., `SessionPolicyServiceTests`) - mock dependencies
- **Integration Tests**: `*IntegrationTests.java` (e.g., `SecurityLevelServiceIntegrationTests`) - use `@SpringBootTest` with H2
- **Test Configuration**: `application-test.yml` switches to H2 in-memory database

### Running Specific Tests
```bash
# Run single test class
./gradlew :session-management:test --tests SessionPolicyServiceTests

# Run tests matching pattern
./gradlew test --tests '*SecurityLevel*'

# Run with debug output
./gradlew test --info --tests SessionPolicyFilterTests
```

## Database Schema (Flyway Migrations)

### Core Tables
- `session_policies`: Policy metadata (name, order, status, default flag)
- `session_policy_scopes`: Assignments to tenants/groups/users (with exclusion support)
- `session_policy_rules`: Evaluation rules (conditions JSONB, effect, session limits, MFA requirements)
- `session_rule_exclusions`: Per-user rule exemptions
- `user_security_states`: Current security level per user/tenant
- `user_security_events`: Event history for risk calculation

### Migration Workflow
1. Create migration: `V{number}__{description}.sql` in `db/migration/`
2. Flyway applies on startup if `spring.flyway.enabled: true`
3. Update JPA entities to match new schema
4. Never modify existing migrations - create new ones

## Development Guidelines

### Code Style
- **Lombok**: Maximize use of `@Getter`, `@NoArgsConstructor`, `@AllArgsConstructor`, `@Builder`
- **Records**: Use for DTOs and immutable value objects (e.g., `SessionLimitSettings`)
- **Entities**: JPA classes with protected no-arg constructors, factory methods (`create()`), business methods

### SOLID Principles in Practice
- **Single Responsibility**: Separate repositories for JPA vs JDBC bulk operations
- **Open/Closed**: `PolicyConditionEvaluator` interface extensible without modifying `SessionPolicyService`
- **Liskov Substitution**: All evaluators interchangeable via `supports(PolicyConditionType)` contract
- **Interface Segregation**: Narrow interfaces like `SessionPolicyRepository` with specific query methods
- **Dependency Inversion**: Services depend on repository interfaces, not concrete implementations

### Layered Dependencies
```
Presentation (Controllers)
    ↓ depends on
Application (Services, DTOs)
    ↓ depends on
Domain (Entities, Value Objects)
    ↓ depends on
Infrastructure (Repositories, Evaluators) → implements interfaces from Domain/Application
```

## API Endpoints

### Session Policy APIs (REST)
- `GET /api/policies`: List all policies
- `POST /api/policies`: Create policy
- `PUT /api/policies/{id}`: Update policy
- `POST /api/policies/evaluate`: Test policy evaluation
- `POST /api/policies/{id}/scopes`: Bulk update assignments

### Session Management APIs
- `POST /admin/sessions/expire/tenant/{tenantId}`: Expire all sessions for tenant
- `POST /admin/sessions/expire/group/{tenantId}/{group}`: Expire sessions for group
- `POST /admin/sessions/expire/user/{username}`: Expire user sessions
- `POST /admin/cache/policies/evict`: Clear policy cache

### Security Level APIs
- `GET /api/security-level/{tenantId}/{userId}`: Get current security level
- `POST /api/security-level/event`: Record security event
- `GET /api/security-level/{tenantId}/{userId}/events`: List recent events

### Web UI (Thymeleaf)
- `/login`: Login form
- `/home`: Session info dashboard
- `/admin/policies`: Policy management UI
- `/admin/sessions`: Session admin console

## Future Work (PRD Roadmap)

### Planned Enhancements
1. **Authentication Policy Engine**: Multi-step authentication flows with re-authentication duration controls (see PRD.md authentication_rules schema)
2. **Auth Steps**: Chain-based authentication (AND/OR operators, K-of-N requirements) with method ordering
3. **Authenticator Integration**: Email, WebAuthn, TOTP method implementations
4. **Session + Risk Integration**: Automatic re-authentication triggers when security level exceeds threshold
5. **Enhanced Policy Testing**: UI for policy simulation with what-if scenarios

### Next Development Steps
Refer to `docs/` directory for step-by-step implementation guides:
- `step-01-분석.md`: Initial analysis
- `step-02-도메인재설계.md`: Domain redesign with Flyway
- `step-03-애플리케이션레이어정비.md`: Application layer refactoring
- `step-04-데이터마이그레이션정비.md`: Migration cleanup
- `step-05-세션재인증및만료.md`: Re-authentication flows
- `step-06-초기데이터및UI.md`: Seed data and admin UI

## Common Troubleshooting

### Port Conflicts
If MySQL port 3307 is in use:
```bash
docker compose down
# Edit docker-compose.yml to change port mapping
docker compose up -d
```

### Flyway Checksum Errors
```bash
# Reset Flyway (CAUTION: drops all data)
docker compose down -v
docker compose up -d
./gradlew bootRun
```

### Redis Session Issues
```bash
# Clear Redis data
docker compose exec redis redis-cli FLUSHDB
```

### Missing Tenant Context
Session policies require `tenantId` in request context. Ensure `TenantAuthenticationSuccessHandler` sets session attribute:
```java
session.setAttribute("TENANT_ID", tenantId);
```

## Agent: spring-session-redis-architect

A specialized agent (`spring-session-redis-architect`) is available for advanced session architecture tasks:
- Multitenant session management design
- Dynamic session blocking mechanisms
- Tenant isolation strategies
- Policy enforcement patterns

Use this agent for complex session-related architectural decisions.

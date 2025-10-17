# 프로젝트 요약 (spring-session)

## 개요
세션 정책과 사용자 단위 세션 제한을 통합한 Spring Boot 애플리케이션입니다. 정책은 Redis + Caffeine에 캐시되며, 사용자 단위 최대 세션/유휴/최대수명 제한을 적용합니다. 테넌트/그룹/사용자 기준 세션 만료 API를 제공합니다.

## 현재 포함된 파일
- `build.gradle`: Java 21, Spring Boot 3.5.6, Web/Security/JPA/Thymeleaf, Session-Redis, Cache(Caffeine), WebAuthn4J. 런타임 H2, MySQL 커넥터 포함.
- `docker-compose.yml`: MySQL 8.0(호스트 3307), Redis(6379) 컨테이너 정의 및 볼륨 마운트.
- `src/main/resources/application.yml`:
  - MySQL 연결(`jdbc:mysql://127.0.0.1:3307/session_test`), Redis 세션 인덱스 저장소(`namespace: octatco:sso`).
  - JPA `ddl-auto: create-drop` 설정, SQL init `always`.
  - `security.level` 정책 키(이벤트별 TTL/레벨) 정의.
- `src/main/resources/data.sql`: `session_policy`, `session_policy_scope`, `tenant_session_limit`에 대한 예시 시드 데이터 insert.
- `src/main/resources/templates/`:
  - `login.html`: 폼 로그인 UI(테스트 계정 안내 포함).
  - `home.html`: 세션 컨텍스트/속성 표시, 정책 관리 링크 UI.
- `src/test/resources/application-test.yml`: H2 메모리 DB 기반 테스트 설정.

## 추가된 Java 코드(핵심)
- `multitenant.security.SecurityApplication`: 메인 부트스트랩
- `config.SecurityConfig`, `config.CacheConfig`: 보안/캐시 설정
- `policy`: `SessionPolicy`, `SessionPolicyScope`, `PolicyService`, `SessionPolicyRepository`, enum들
- `policy.cache.PolicyCacheService`: 정책 캐시(Redis + Caffeine)
- `session`: `DynamicMaxSessionsSuccessHandler`, `SessionLimitEnforcementFilter`, `UserSessionService`
- `web`: `HomeController`, `SessionMockController`, `SessionAdminController`, `CacheAdminController`

## 실행/테스트 가이드
- 인프라 기동: `docker compose up -d` (MySQL 3307, Redis 6379)
- 앱 실행: `./gradlew bootRun` → `http://localhost:8080`
- 세션 모킹: `GET /session/mock?tenant=tenant1&groups=engineering,security&country=KR`
- 세션 만료: `POST /admin/sessions/expire/{tenant|group|user}/...` (ADMIN 필요)

## 다음 단계 제안
- 정책 조건 평가 고도화(시간/위치/IP)
- 관리자 UI 및 정책 CRUD/시뮬레이션
- 테스트 보완 및 캐시 무효화 흐름 추가

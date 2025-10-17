# 다중 테넌트 세션 보안 예제 (현 상태 안내)

## 개요
이 저장소는 다중 테넌트 환경에서 세션 기반 접근 제어와 보안 레벨을 실험하기 위한 Spring Boot 애플리케이션을 목표로 합니다. 현재는 리소스/설정만 포함되어 있으며 Java 소스(도메인/서비스/컨트롤러/보안 설정)는 아직 추가되지 않았습니다.

## 현재 상태
- 애플리케이션이 동작합니다. 폴더 구조 및 최소 웹 흐름, 보안 설정, 세션 제한 집행 로직이 추가되었습니다.
- 정책/세션 제한 도메인을 통합하였고, 세션 제한은 사용자 단위로 적용됩니다.
- 인프라(MySQL, Redis)는 `docker-compose.yml`로 기동합니다.

## 프로젝트 구조
```
src/main/resources/
├── application.yml      # DB, Redis 세션, JPA, 보안 레벨 설정 키
├── data.sql             # 정책/범위/세션 제한 샘플 데이터(insert)
└── templates/
    ├── login.html       # 로그인 폼 UI (테스트 계정 안내)
    └── home.html        # 세션 컨텍스트/속성 표시 UI

src/test/resources/
└── application-test.yml # H2 기반 테스트 설정

docker-compose.yml       # MySQL(3307), Redis(6379) 로컬 개발용 컨테이너
build.gradle             # Java 21, Spring Boot 3.5.6, Web/Security/JPA/Thymeleaf, Session-Redis
```

## 실행 방법
- 의존 서비스 기동: `docker compose up -d`
- 앱 실행: `./gradlew bootRun` → 기본 `http://localhost:8080`

## 구성 키 요약 (`application.yml`)
- `spring.datasource`: MySQL 연결(포트 3307)
- `spring.session.redis`: 인덱스 저장소 사용, `namespace: octatco:sso`
- `spring.jpa.hibernate.ddl-auto: create-drop`: 엔티티 추가 후 자동 스키마 생성/삭제
- `security.level`: 이벤트별 보안 레벨/TTL(예: `LOGIN_FAILURE`, `PASSWORD_RESET`, `SUSPICIOUS_IP`, `DEVICE_CHANGE`)

## 시드 데이터 (`data.sql`)
- 테이블: `session_policy`, `session_policy_scope`에 insert 문 포함.
- 사용자 단위 세션 제한은 `session_policy` 컬럼(`user_max_sessions`, `user_max_idle_seconds`, `user_max_duration_seconds`)로 통합되었습니다.

## 주요 기능
- 사용자 단위 세션 제한: 정책으로 정의된 `user_max_*` 값에 따라
  - 최대 동시 세션 수 초과 시 오래된 세션부터 만료
  - 세션 유휴 시간(`maxInactiveInterval`)과 최대 수명(생성 시각 기준) 적용
- 세션 만료 API (관리자 권한 필요):
  - `POST /admin/sessions/expire/tenant/{tenantId}`: 테넌트 하위 사용자 세션 만료
  - `POST /admin/sessions/expire/group/{tenantId}/{group}`: 그룹 하위 사용자 세션 만료
  - `POST /admin/sessions/expire/user/{username}`: 특정 사용자 세션 만료
- 정책 캐싱: Redis + Caffeine에 정책 전체 스냅샷을 캐싱하여 조회 성능 향상
  - 캐시 비우기: `POST /admin/cache/policies/evict`

## 다음 단계 (가이드라인 정렬)
- 정책 평가 고도화(시간/위치/IP 조건 엔진)
- 관리자 UI 추가(정책 CRUD/시뮬레이션)
- 테스트 보완 및 슬라이스 테스트 추가

## 명령 모음
- 앱 실행(구현 후): `./gradlew bootRun` (기본 `http://localhost:8080`)
- 테스트: `./gradlew test`
- 빌드: `./gradlew build` → `build/libs/security-0.0.1-SNAPSHOT.jar`

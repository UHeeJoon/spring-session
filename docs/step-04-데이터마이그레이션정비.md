## 4단계 데이터 마이그레이션 및 설정 정비

- Flyway 의존성을 추가하고 `application.yml` / `application-test.yml` 모두에서 `ddl-auto=none`, `flyway.enabled=true`로 설정을 통일했습니다.
- PRD에 정의된 세션 정책 테이블 구조를 `V1__create_session_policy_schema.sql`로 구현하여 운영/테스트 환경에서 동일한 스키마가 적용되도록 했습니다.
- 초기 데이터 삽입에 사용되던 `data.sql`를 제거해 Flyway 이력과 충돌하지 않도록 했으며, H2 테스트 프로필에서도 동일한 마이그레이션 경로(`classpath:db/migration`)를 사용하게 구성했습니다.

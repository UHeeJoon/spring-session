## 2단계 세션 정책 도메인 재설계

- Flyway 스키마 구조에 맞춰 `session_policies`, `session_policy_assignments`, `session_policy_rules`, `session_rule_exclusions` 엔티티를 Lombok 기반 JPA 클래스로 재구성하고, record 기반 도메인 모델(`SessionPolicy`, `SessionPolicyRule`, `SessionPolicyAssignment`, `SessionRuleExclusion`)로 분리했습니다.
- `SessionPolicyMapper`를 통해 JPA 엔티티 → 도메인 객체 변환을 담당하도록 하여 읽기 전용 쿼리 레이어와 애플리케이션 서비스 간 의존성을 단순화했습니다.
- 정책 평가 서비스(`SessionPolicyService`)는 도메인 record를 활용하여 규칙/스코프를 순차 평가하며, 조건 평가기 인터페이스를 `SessionPolicyRule` 기반으로 갱신해 SOLID 구조를 유지했습니다.
- Flyway 마이그레이션을 위한 `V1__create_session_policy_schema.sql`을 작성하고 JPA 설정을 `ddl-auto=none`으로 정리하여 엔티티와 스키마 정의가 분리되도록 했습니다.

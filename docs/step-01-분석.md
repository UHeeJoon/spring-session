## 1단계 분석 결과

- 세션 정책 도메인에 `multitenant.security.policy` 패키지와 `multitenant.security.policy.domain` 패키지가 공존하면서 동일한 엔티티/VO가 중복 정의되어 있음. 두 패키지를 혼용하면서 `SessionPolicyRepository#findAllActiveWithScopes()`처럼 서로 다른 타입을 반환하고 있어 런타임 캐스팅 오류 위험이 큼.
- 정책 캐시(`PolicyCacheService`)와 평가 로직(`SessionPolicyService`, `PolicyService`, `SessionPolicyFilter`, `SessionLimitEnforcementFilter`)이 서로 다른 도메인 모델을 사용하며 규칙 평가, 세션 만료, 보안 수준 계산이 중복/상충되는 구조. Layered Architecture 원칙이 무너져 있고 책임이 필터/핸들러에 흩어져 있음.
- 데이터베이스 스키마는 단순 `session_policy`, `session_policy_scope` 테이블만 사용 중이나 PRD는 `session_policies`, `session_policy_assignments`, `session_policy_rules`, `session_rule_exclusions` 등 보다 세분화된 구조와 인덱스 구성을 요구함. Flyway가 없는 상태에서 `spring.jpa.hibernate.ddl-auto=create`로 실행되어 이식성/이력 관리가 불가능.
- 테넌트/그룹 단위의 세션 만료, 리스크 기반 재인증 수준 산출 및 수단 안내 기능이 아직 구현되어 있지 않고, 기존 보안 레벨 서비스는 재인증 수단/단계와 연계되지 않음.
- 테스트는 현재 구조에 맞춰 작성되어 있어 리팩토링 후 새 도메인 구조에 맞는 단위/통합 테스트 재구성이 필요.

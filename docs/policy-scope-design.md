# Session Policy Scope 설계 메모

## `session_policy_scopes.owner_type`

- `owner_type = 'POLICY'`  
  - 정책 전체에 적용되는 대상/제외 범위를 의미합니다.  
  - 테넌트, 그룹, 사용자 단위의 포함/제외가 모두 여기로 저장됩니다.
- `owner_type = 'RULE'`  
  - 특정 규칙(SessionPolicyRule)에만 적용되는 예외 범위를 표현합니다.  
  - UI에서는 아직 사용하지 않지만, 규칙에서만 특정 사용자/그룹을 허용하거나 차단해야 하는 시나리오(예: “모든 사용자는 차단, 단 특정 사용자만 허용”)를 지원하기 위해 도메인 레벨에서 유지하고 있습니다.
  - 규칙 평가 시 `SessionPolicyRule.isExcludedFor` 메서드가 RULE 스코프를 사용하므로, 향후 기능 확장 시 스키마 변경 없이 활용 가능합니다.

## 데이터 삽입/수정 전략

- 정책 생성/수정 시 `SessionPolicyScopeBulkRepository`가 정책 단위로 기존 스코프를 삭제한 뒤 `NamedParameterJdbcTemplate.batchUpdate`를 통해 한 번에 삽입합니다.
  - JDBC 배치를 사용하므로 대상 수에 비례한 INSERT 호출을 최소화하면서도, 트랜잭션 내에서 일관성을 유지합니다.
  - RULE 스코프 등 세분화가 필요할 경우, 동일한 흐름에 조건을 추가해 부분 삭제/삽입으로 확장할 수 있습니다.

## 정리

- RULE 스코프는 규칙 수준 제외/허용을 위한 확장 포인트로 유지하는 것이 적절합니다.
- 대량 데이터 환경에서 정책 스코프는 JDBC 배치 기반 일괄 삽입으로 저장되며, 규칙은 개별적으로 활성/비활성 토글이 가능합니다.

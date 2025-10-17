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

- 정책 생성 시 `SessionPolicyScope.policyScope(...)`를 호출하여 포함/제외 항목을 개별 엔티티로 삽입합니다.  
  - 현재 구현은 수량이 많을수록 INSERT 문이 늘어납니다.
  - 다량의 데이터를 다루는 환경에서는 다음을 고려할 수 있습니다.
    - **JPA 배치 옵션 활성화** (`hibernate.jdbc.batch_size`) + `SessionPolicyScope`에 대한 `saveAll` 사용.
    - 또는, 범위 정보를 별도 테이블(예: `policy_scope_values (policy_id, scope_type, include, value)`)로 정규화하여 일괄 INSERT 수행.
    - 단순 문자열 리스트라면 JSON 컬럼으로 직렬화해 한 번에 저장하는 전략도 가능합니다.
- 정책 수정은 현재 “기존 스코프 삭제 → 새 스코프 삽입” 방식으로 동작합니다.
  - 대상이 많을 경우 upsert 전략(예: value 기준 동일성 비교 후 변경분만 반영)을 도입하면 불필요한 DELETE/INSERT를 줄일 수 있습니다.
  - 또 다른 선택지는 기존 스코프를 유지하면서 필요한 값만 추가/삭제하는 도메인 메서드를 제공하는 것입니다.

## 정리

- RULE 스코프는 규칙 수준 제외/허용을 위한 확장 포인트로 유지하는 것이 적절합니다.
- 대량 데이터 환경에서는 배치/Upsert 전략을 적용해 INSERT/DELETE 수를 줄이거나, 스키마 구조를 값 리스트 기반으로 단순화하는 리팩터링을 고려해야 합니다.

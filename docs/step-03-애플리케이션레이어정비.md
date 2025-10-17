## 3단계 애플리케이션 레이어 정비

- `SessionPolicyRepository`를 읽기/쓰기 역할로 분리하여 조회 전용 레이어는 record 도메인으로, 관리자 기능은 Lombok 기반 JPA 엔티티를 사용해 생성/토글/삭제를 수행하도록 구성했습니다.
- 관리자 서비스(`PolicyAdminService`)를 재작성하여 폼 입력 → Flyway 스키마에 맞는 엔티티 생성 → 도메인 변환 흐름을 단순화하였고, 스코프/규칙 정보는 record 요약(`PolicySummary`)로 노출되도록 변경했습니다.
- Thymeleaf 템플릿은 새로운 요약 구조를 반영해 정책 상태, 기본 정책 여부, 규칙 목록(조건/효과)을 표시하도록 수정했습니다.
- 평가 서비스(`SessionPolicyService`)는 assignments·rules 기반의 다단계 매칭 로직으로 교체되어 중복된 정책/세션 제한 로직을 제거했습니다.

package multitenant.authentication.domain;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;

/**
 * 사용자 인증 정보 엔티티
 *
 * <p>사용자가 등록한 인증 방법(TOTP, Passkey 등)의 정보를 저장합니다.</p>
 *
 * @since Phase 1
 */
@Entity
@Table(name = "user_authentication_credentials")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class UserAuthenticationCredential {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "tenant_id", nullable = false, length = 64)
    private String tenantId;

    @Column(name = "user_id", nullable = false, length = 64)
    private String userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AuthenticationMethod method;

    @Column(nullable = false)
    private Boolean enabled;

    @Column(length = 100)
    private String label;

    // 인증 방법별 데이터 (JSON, 암호화됨)
    // TOTP: {"secret": "encrypted_base32_secret"}
    // Passkey: {"credentialId": "...", "publicKey": "...", "signCount": 0}
    @Column(name = "credential_data", columnDefinition = "TEXT")
    private String credentialData;

    @Column(name = "last_used_at")
    private Instant lastUsedAt;

    @Column(name = "registered_at", nullable = false)
    private Instant registeredAt;

    /**
     * 새로운 인증 정보 등록
     */
    public static UserAuthenticationCredential create(
            String tenantId,
            String userId,
            AuthenticationMethod method,
            String label,
            String credentialData) {

        return new UserAuthenticationCredential(
                null,
                tenantId,
                userId,
                method,
                true,  // 기본적으로 활성화
                label,
                credentialData,
                null,  // 아직 사용하지 않음
                Instant.now()
        );
    }

    /**
     * 인증 정보 활성화
     */
    public void enable() {
        this.enabled = true;
    }

    /**
     * 인증 정보 비활성화
     */
    public void disable() {
        this.enabled = false;
    }

    /**
     * 라벨 업데이트
     */
    public void updateLabel(String label) {
        this.label = label;
    }

    /**
     * 인증 정보 데이터 업데이트
     */
    public void updateCredentialData(String credentialData) {
        this.credentialData = credentialData;
    }

    /**
     * 마지막 사용 시각 업데이트
     */
    public void markUsed() {
        this.lastUsedAt = Instant.now();
    }

    /**
     * 활성화 상태 확인
     */
    public boolean isEnabled() {
        return this.enabled != null && this.enabled;
    }
}

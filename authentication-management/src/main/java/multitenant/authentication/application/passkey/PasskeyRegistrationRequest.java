package multitenant.authentication.application.passkey;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Passkey 등록 요청
 *
 * @param challenge Base64URL 인코딩된 챌린지
 * @param rpId Relying Party ID
 * @param rpName Relying Party 이름
 * @param userId 사용자 ID
 * @param userName 사용자 이름
 * @param userDisplayName 사용자 표시 이름
 */
public record PasskeyRegistrationRequest(
        String challenge,
        String rpId,
        String rpName,
        String userId,
        String userName,
        String userDisplayName
) {
    @JsonCreator
    public PasskeyRegistrationRequest(
            @JsonProperty("challenge") String challenge,
            @JsonProperty("rpId") String rpId,
            @JsonProperty("rpName") String rpName,
            @JsonProperty("userId") String userId,
            @JsonProperty("userName") String userName,
            @JsonProperty("userDisplayName") String userDisplayName
    ) {
        this.challenge = challenge;
        this.rpId = rpId;
        this.rpName = rpName;
        this.userId = userId;
        this.userName = userName;
        this.userDisplayName = userDisplayName;
    }
}

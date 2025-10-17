package multitenant.security.session;

import org.springframework.session.FindByIndexNameSessionRepository;

public final class SessionLimitSupport {

  public static final String SESSION_INDEX_KEY_ATTRIBUTE =
      FindByIndexNameSessionRepository.PRINCIPAL_NAME_INDEX_NAME;

  private SessionLimitSupport() {
  }
}


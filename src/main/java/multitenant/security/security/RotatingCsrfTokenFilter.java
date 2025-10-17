package multitenant.security.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.web.filter.OncePerRequestFilter;
import jakarta.servlet.http.HttpServletResponseWrapper;

/**
 * Rotates CSRF token on every request after validation has occurred (placed after CsrfFilter).
 * Ensures a fresh token is issued via cookie for subsequent requests.
 */
public class RotatingCsrfTokenFilter extends OncePerRequestFilter {

  private final CsrfTokenRepository csrfTokenRepository;

  public RotatingCsrfTokenFilter(CsrfTokenRepository csrfTokenRepository) {
    this.csrfTokenRepository = csrfTokenRepository;
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
      FilterChain filterChain) throws ServletException, IOException {
    // Ensure a token is present for this request
    CsrfToken current = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
    if (current == null) {
      current = csrfTokenRepository.generateToken(request);
      csrfTokenRepository.saveToken(current, request, response);
      request.setAttribute(CsrfToken.class.getName(), current);
      request.setAttribute(current.getParameterName(), current);
    }

    boolean safe = isSafeMethod(request.getMethod());
    if (safe) {
      // 안전 메서드(GET/HEAD/OPTIONS): 회전 금지 (폼/쿠키 불일치 방지)
      filterChain.doFilter(request, response);
      return;
    }

    // 응답 시점에 회전 저장(리다이렉트/에러 포함)
    HttpServletResponseWrapper wrapper = new HttpServletResponseWrapper(response) {
      private boolean rotated = false;
      private void rotateOnce() {
        if (rotated) return;
        CsrfToken next = csrfTokenRepository.generateToken(request);
        csrfTokenRepository.saveToken(next, request, this);
        request.setAttribute(CsrfToken.class.getName(), next);
        request.setAttribute(next.getParameterName(), next);
        rotated = true;
      }
      @Override public void sendRedirect(String location) throws IOException { rotateOnce(); super.sendRedirect(location); }
      @Override public void sendError(int sc, String msg) throws IOException { rotateOnce(); super.sendError(sc, msg); }
      @Override public void sendError(int sc) throws IOException { rotateOnce(); super.sendError(sc); }
      @Override public void flushBuffer() throws IOException { rotateOnce(); super.flushBuffer(); }
    };

    filterChain.doFilter(request, wrapper);

    // Rotate for the next request on normal responses as well
    if (!wrapper.isCommitted()) {
      CsrfToken next = csrfTokenRepository.generateToken(request);
      csrfTokenRepository.saveToken(next, request, wrapper);
      request.setAttribute(CsrfToken.class.getName(), next);
      request.setAttribute(next.getParameterName(), next);
    }
  }

  private boolean isSafeMethod(String method) {
    return "GET".equalsIgnoreCase(method) || "HEAD".equalsIgnoreCase(method) || "OPTIONS".equalsIgnoreCase(method);
  }
}

package multitenant.security.web;

import jakarta.servlet.http.HttpSession;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.List;
import multitenant.security.policy.filter.SessionPolicyFilter;
import multitenant.security.security.TenantUserDetails;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class AuthController {

  @GetMapping("/login")
  public String login() {
    return "login";
  }

  @GetMapping("/")
  public String home(Model model, HttpSession session) {
    Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
    Object principal = authentication != null ? authentication.getPrincipal() : null;

    if (principal instanceof TenantUserDetails details) {
      model.addAttribute("username", details.getUsername());
      model.addAttribute("tenantId", details.getTenantId());
      model.addAttribute("groups", details.getGroups());
      model.addAttribute("countryCode", details.getCountryCode());
    } else if (authentication != null) {
      model.addAttribute("username", authentication.getName());
    }

    Map<String, Object> sessionMap = new LinkedHashMap<>();
    if (session != null) {
      session.getAttributeNames().asIterator().forEachRemaining(name ->
          sessionMap.put(name, session.getAttribute(name))
      );

      if (!model.containsAttribute("tenantId")) {
        Object tenantSession = session.getAttribute("tenantId");
        if (tenantSession != null) {
          model.addAttribute("tenantId", tenantSession.toString());
        }
      }

      if (!model.containsAttribute("groups")) {
        Object groupsAttr = session.getAttribute("groupIds");
        if (groupsAttr instanceof Iterable<?> iterable) {
          model.addAttribute("groups", toStringList(iterable));
        } else if (groupsAttr instanceof String str && !str.isBlank()) {
          model.addAttribute("groups", java.util.List.of(str));
        }
      }

      if (!model.containsAttribute("countryCode")) {
        Object country = session.getAttribute("countryCode");
        if (country != null) {
          model.addAttribute("countryCode", country.toString());
        }
      }

      Object reauthAttr = session.getAttribute(SessionPolicyFilter.SESSION_SECURITY_REAUTH_METHODS_ATTR);
      if (reauthAttr instanceof Iterable<?> iterable) {
        model.addAttribute("reauthMethods", toStringList(iterable));
      }
    }

    model.addAttribute("sessionAttributes", sessionMap);
    return "home";
  }

  private List<String> toStringList(Iterable<?> source) {
    List<String> result = new java.util.ArrayList<>();
    for (Object value : source) {
      if (value != null) {
        String text = value.toString().trim();
        if (!text.isEmpty()) {
          result.add(text);
        }
      }
    }
    return result;
  }
}

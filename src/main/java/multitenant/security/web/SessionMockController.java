package multitenant.security.web;

import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.List;

@RestController
public class SessionMockController {

    @GetMapping("/session/mock")
    public ResponseEntity<?> mock(@RequestParam(required = false) String tenant,
                                  @RequestParam(required = false) String user,
                                  @RequestParam(required = false) String groups,
                                  @RequestParam(required = false) String country,
                                  HttpSession session) {
        if (tenant != null) session.setAttribute("tenantId", tenant);
        if (user != null) session.setAttribute("userId", user);
        if (country != null) session.setAttribute("country", country);
        if (groups != null) {
            List<String> gs = Arrays.stream(groups.split(",")).map(String::trim).toList();
            session.setAttribute("groups", gs);
            session.setAttribute("groupsCsv", String.join(",", gs));
        }
        return ResponseEntity.ok().body("OK");
    }
}

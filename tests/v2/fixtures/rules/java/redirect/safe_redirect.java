package fixtures.redirect;

import java.io.IOException;
import java.util.UUID;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

public class SafeRedirectServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String _unused = request.getParameter("next");
        response.sendRedirect("/dashboard");
    }
}

@Controller
class SafeLoginController {
    private static final String DOCS_PREFIX = "/docs/";
    private static final String AUTHORIZE_URL = "https://auth.example.com/oauth";

    @GetMapping("/after-login")
    public String afterLogin(@RequestParam("returnUrl") String returnUrl) {
        return "redirect:/home";
    }

    @GetMapping("/bounce")
    public RedirectView bounce(@RequestParam("target") String target) {
        return new RedirectView("/welcome");
    }

    @GetMapping("/users")
    public void users(
            @RequestParam("id") String id,
            HttpServletResponse response) throws IOException {
        String base = System.getenv("APP_BASE");
        response.sendRedirect("/users/" + id);
        response.sendRedirect(DOCS_PREFIX + id);
        response.sendRedirect(AUTHORIZE_URL + "?app_id=" + id);
        response.sendRedirect(String.format("%s/cb?id=%s", base, id));
        response.sendRedirect(UUID.fromString(id).toString());
    }
}

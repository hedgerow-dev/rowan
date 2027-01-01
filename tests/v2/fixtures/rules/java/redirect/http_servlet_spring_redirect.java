package fixtures.redirect;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

public class RedirectServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String next = request.getParameter("next");
        response.sendRedirect(next); // expect: http_input
    }
}

@Controller
class LoginController {
    @GetMapping("/after-login")
    public String afterLogin(@RequestParam("returnUrl") String returnUrl) {
        return "redirect:" + returnUrl; // expect: http_input
    }

    @GetMapping("/bounce")
    public RedirectView bounce(@RequestParam("target") String target) {
        return new RedirectView(target); // expect: http_input
    }

    @GetMapping("/bypasses")
    public void bypasses(
            @RequestParam("next") String next,
            HttpServletResponse response) throws IOException {
        String base = "https://app.example.com";
        response.sendRedirect("/" + next); // expect: http_input
        response.sendRedirect(base + "/" + next); // expect: http_input
        response.sendRedirect(next + "/orders/"); // expect: http_input
    }
}

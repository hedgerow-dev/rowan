package fixtures.redirect

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.util.UUID
import javax.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.servlet.view.RedirectView

@Controller
class SafeRedirectController {
    @GetMapping("/servlet")
    fun viaServlet(@RequestParam("next") next: String, response: HttpServletResponse) {
        response.sendRedirect("/dashboard")
    }

    @GetMapping("/after-login")
    fun afterLogin(@RequestParam("returnUrl") returnUrl: String): String {
        return "redirect:/home"
    }

    @GetMapping("/bounce")
    fun bounce(@RequestParam("target") target: String): RedirectView {
        return RedirectView("/welcome")
    }

    @GetMapping("/safe-prefixes")
    fun safePrefixes(
        @RequestParam("id") id: String,
        response: HttpServletResponse,
    ) {
        val base = System.getenv("APP_BASE") ?: "https://app.example.com"
        response.sendRedirect("/users/" + id)
        response.sendRedirect("/users/$id")
        response.sendRedirect(base + "?next=" + id)
        response.sendRedirect(UUID.fromString(id).toString())
    }
}

fun Application.safeRedirectRoutes() {
    routing {
        get("/go") {
            val _requested = call.request.queryParameters["url"]
            call.respondRedirect("/home")
        }
    }
}

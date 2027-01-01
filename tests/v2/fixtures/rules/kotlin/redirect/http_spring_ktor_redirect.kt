package fixtures.redirect

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import javax.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.servlet.view.RedirectView

@Controller
class RedirectController {
    @GetMapping("/servlet")
    fun viaServlet(@RequestParam("next") next: String, response: HttpServletResponse) {
        response.sendRedirect(next) // expect: http_input
    }

    @GetMapping("/after-login")
    fun afterLogin(@RequestParam("returnUrl") returnUrl: String): String {
        return "redirect:$returnUrl" // expect: http_input
    }

    @GetMapping("/bounce")
    fun bounce(@RequestParam("target") target: String): RedirectView {
        return RedirectView(target) // expect: http_input
    }

    @GetMapping("/bypasses")
    fun bypasses(@RequestParam("next") next: String, response: HttpServletResponse) {
        val base = "https://app.example.com"
        val scheme = "https:"
        response.sendRedirect("/$next") // expect: http_input
        response.sendRedirect("$base/$next") // expect: http_input
        response.sendRedirect("$scheme/$next") // expect: http_input
        response.sendRedirect(next + "/orders/") // expect: http_input
    }
}

fun Application.redirectRoutes() {
    routing {
        get("/go") {
            val target = call.request.queryParameters["url"] ?: "/home"
            call.respondRedirect(target) // expect: http_input
        }
    }
}

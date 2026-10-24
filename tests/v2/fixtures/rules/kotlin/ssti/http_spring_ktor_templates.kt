package fixtures.ssti

import freemarker.template.Configuration
import freemarker.template.Template
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.StringReader
import java.io.StringWriter
import org.apache.velocity.VelocityContext
import org.apache.velocity.app.Velocity
import org.springframework.web.bind.annotation.*

@RestController
class GreetingController(private val cfg: Configuration) {
    @GetMapping("/greet")
    fun greet(@RequestParam template: String): String {
        val out = StringWriter()
        Velocity.evaluate(VelocityContext(), out, "greet", template) // expect: http_input
        return out.toString()
    }
}

fun Application.mail(cfg: Configuration) {
    routing {
        post("/mail/preview") {
            val body = call.receiveText()
            val tpl = Template("preview", StringReader(body), cfg) // expect: http_input
            tpl.process(mapOf("user" to "x"), StringWriter())
        }
    }
}

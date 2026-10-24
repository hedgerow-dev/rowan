package fixtures.ssti

import freemarker.template.Configuration
import java.io.StringWriter
import org.apache.velocity.VelocityContext
import org.apache.velocity.app.Velocity
import org.springframework.web.bind.annotation.*
import org.thymeleaf.TemplateEngine
import org.thymeleaf.context.Context

@RestController
class SafeGreeting(private val cfg: Configuration, private val engine: TemplateEngine) {
    @GetMapping("/greet")
    fun greet(@RequestParam name: String): String {
        val ctx = VelocityContext()
        ctx.put("name", name)
        val out = StringWriter()
        Velocity.evaluate(ctx, out, "greet", "Hello \$name")
        cfg.getTemplate("greet.ftl").process(mapOf("name" to name), out)
        val model = Context()
        model.setVariable("name", name)
        return engine.process("greeting", model)
    }
}

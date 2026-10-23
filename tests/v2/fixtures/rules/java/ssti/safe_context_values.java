package fixtures.ssti;

import java.io.StringWriter;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import org.springframework.web.bind.annotation.*;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

// The input is a value in the template's context, not template text.
@RestController
public class SafeGreeting {
    private final TemplateEngine templateEngine = new TemplateEngine();

    @GetMapping("/safe/greet")
    public String greet(@RequestParam String name) {
        VelocityContext context = new VelocityContext();
        context.put("name", name);
        StringWriter out = new StringWriter();
        Velocity.evaluate(context, out, "greet", "Hello $name");
        Context ctx = new Context();
        ctx.setVariable("name", name);
        return templateEngine.process("greeting", ctx);
    }
}

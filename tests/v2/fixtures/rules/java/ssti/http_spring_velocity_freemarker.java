package fixtures.ssti;

import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;
import java.io.StringWriter;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.Velocity;
import org.springframework.web.bind.annotation.*;

@RestController
public class GreetingController {
    private final Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);

    @GetMapping("/greet")
    public String greet(@RequestParam String template) throws Exception {
        StringWriter out = new StringWriter();
        Velocity.evaluate(new VelocityContext(), out, "greet", template); // expect: http_input
        return out.toString();
    }

    @PostMapping("/render")
    public String render(@RequestBody String source) throws Exception {
        Template t = new Template("user", new StringReader(source), cfg); // expect: http_input
        StringWriter out = new StringWriter();
        t.process(null, out);
        return out.toString();
    }
}

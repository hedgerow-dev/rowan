package fixtures.ssti;

import org.springframework.ai.tool.annotation.Tool;
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;

public class EmailTools {
    private final TemplateEngine templateEngine;

    EmailTools(TemplateEngine templateEngine) {
        this.templateEngine = templateEngine;
    }

    @Tool(description = "Render an email body from a template")
    public String renderEmail(String template, String name) {
        Context ctx = new Context();
        ctx.setVariable("name", name);
        return templateEngine.process(template, ctx); // expect: tool_param
    }
}

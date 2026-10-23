package fixtures.code;

import java.util.Map;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import org.mvel2.MVEL;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.web.bind.annotation.*;

// The input is a variable, root object or binding of a fixed expression.
@RestController
public class SafeFixedExpressions {
    private final ExpressionParser parser = new SpelExpressionParser();
    private final ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");

    @GetMapping("/safe/length")
    public Object length(@RequestParam String name) throws Exception {
        Object spel = parser.parseExpression("length()").getValue(name);
        Object mvel = MVEL.eval("name.length()", Map.of("name", name));
        engine.put("name", name);
        Object js = engine.eval("name.length");
        return spel + " " + mvel + " " + js;
    }
}

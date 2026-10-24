package fixtures.code

import javax.script.ScriptEngineManager
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.SimpleEvaluationContext
import org.springframework.web.bind.annotation.*

@RestController
class SafeCalc {
    data class Order(val total: Int)

    @GetMapping("/field")
    fun field(@RequestParam path: String): Any? {
        val parser = SpelExpressionParser()
        val ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build()
        return parser.parseExpression(path).getValue(ctx, Order(3))
    }

    // The input is a binding of a fixed script, not script text.
    @GetMapping("/double")
    fun double(@RequestParam n: String): Any? {
        val engine = ScriptEngineManager().getEngineByName("js")
        engine.put("n", n)
        return engine.eval("n * 2")
    }
}

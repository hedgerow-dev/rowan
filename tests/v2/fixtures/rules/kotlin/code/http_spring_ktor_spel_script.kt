package fixtures.code

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import javax.script.ScriptEngineManager
import ognl.Ognl
import org.mvel2.MVEL
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.web.bind.annotation.*

@RestController
class CalcController {
    private val parser = SpelExpressionParser()

    @GetMapping("/calc")
    fun calc(@RequestParam expr: String): Any? = parser.parseExpression(expr).value // expect: http_input

    @GetMapping("/eval")
    fun eval(@RequestParam expr: String): Any? {
        val p = SpelExpressionParser()
        return p.parseExpression(expr).getValue() // expect: http_input
    }

    @PostMapping("/rule")
    fun rule(@RequestBody rule: String): Any? {
        Ognl.getValue(rule, mapOf<String, Any>(), Any()) // expect: http_input
        return MVEL.eval(rule) // expect: http_input
    }
}

fun Application.scripts() {
    routing {
        post("/script") {
            val script = call.receiveText()
            val engine = ScriptEngineManager().getEngineByName("kotlin")
            engine.eval(script) // expect: http_input
        }
    }
}

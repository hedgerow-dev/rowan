package fixtures.code;

import org.springframework.expression.Expression;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.web.bind.annotation.*;

@RestController
public class CalculatorController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/calc")
    public Object calc(@RequestParam String expr) {
        return parser.parseExpression(expr).getValue(); // expect: http_input
    }

    @PostMapping("/rule")
    public Object rule(@RequestBody String rule) {
        StandardEvaluationContext context = new StandardEvaluationContext(this);
        Expression expression = new SpelExpressionParser().parseExpression(rule); // expect: http_input
        return expression.getValue(context);
    }

    // A SimpleEvaluationContext clears only the expression it evaluates.
    @GetMapping("/mixed")
    public Object mixed(@RequestParam String expr, @RequestParam String field) {
        EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        Object all = parser.parseExpression(expr).getValue(); // expect: http_input
        return parser.parseExpression(field).getValue(context, all);
    }
}

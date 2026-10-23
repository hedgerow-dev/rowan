package fixtures.code;

import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.web.bind.annotation.*;

// A SimpleEvaluationContext allows property access only: no types,
// constructors or bean references.
@RestController
public class SafeCalculator {
    private final ExpressionParser parser = new SpelExpressionParser();

    @GetMapping("/safe/inline")
    public Object inline(@RequestParam String expr, @RequestParam String name) {
        return parser.parseExpression(expr)
                .getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build(), name);
    }

    @GetMapping("/safe/variable")
    public Object variable(@RequestParam String expr, @RequestParam String name) {
        EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return parser.parseExpression(expr).getValue(context, name);
    }

    @GetMapping("/safe/two-step")
    public Object twoStep(@RequestParam String expr, @RequestParam String name) {
        EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().withRootObject(name).build();
        Expression expression = parser.parseExpression(expr);
        return expression.getValue(context);
    }

    @GetMapping("/safe/two-step-inline")
    public Object twoStepInline(@RequestParam String expr, @RequestParam String name) {
        Expression expression = parser.parseExpression(expr);
        return expression.getValue(SimpleEvaluationContext.forReadWriteDataBinding().build(), name);
    }
}

package fixtures.code;

import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.MapContext;
import org.springframework.ai.tool.annotation.Tool;

public class FormulaTools {
    private final JexlEngine jexl = new JexlBuilder().create();

    @Tool(description = "Evaluate a spreadsheet formula")
    public Object formula(String formula) {
        return jexl.createExpression(formula).evaluate(new MapContext()); // expect: tool_param
    }

    @Tool(description = "Run a data transformation script")
    public Object transform(String script) {
        return new JexlBuilder().create().createScript(script).execute(new MapContext()); // expect: tool_param
    }
}

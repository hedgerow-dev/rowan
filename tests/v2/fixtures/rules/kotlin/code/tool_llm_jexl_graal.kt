package fixtures.code

import dev.langchain4j.agent.tool.Tool
import dev.langchain4j.model.chat.ChatLanguageModel
import org.apache.commons.jexl3.JexlBuilder
import org.apache.commons.jexl3.MapContext
import org.graalvm.polyglot.Context

class FormulaTools(private val model: ChatLanguageModel) {
    @Tool("Evaluate a spreadsheet formula")
    fun formula(expression: String): Any? {
        val jexl = JexlBuilder().strict(true).create()
        return jexl.createExpression(expression).evaluate(MapContext()) // expect: tool_param
    }

    fun solve(task: String): String {
        val code = model.generate("Write JavaScript that solves: $task")
        val ctx = Context.create("js")
        return ctx.eval("js", code).toString() // expect: llm_output
    }
}

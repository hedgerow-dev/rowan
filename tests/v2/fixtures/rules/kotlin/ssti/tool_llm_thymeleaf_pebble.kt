package fixtures.ssti

import dev.langchain4j.agent.tool.Tool
import dev.langchain4j.model.chat.ChatLanguageModel
import io.pebbletemplates.pebble.PebbleEngine
import org.thymeleaf.TemplateEngine
import org.thymeleaf.context.Context
import org.thymeleaf.templateresolver.StringTemplateResolver

class ReportTools(private val model: ChatLanguageModel) {
    @Tool("Render a report layout")
    fun render(layout: String): String {
        val engine = TemplateEngine()
        engine.setTemplateResolver(StringTemplateResolver())
        return engine.process(layout, Context()) // expect: tool_param
    }

    fun draft(topic: String): String {
        val text = model.generate("Write a Pebble template about $topic")
        val pebble = PebbleEngine.Builder().loader(null).build()
        return pebble.getLiteralTemplate(text).toString() // expect: llm_output
    }
}

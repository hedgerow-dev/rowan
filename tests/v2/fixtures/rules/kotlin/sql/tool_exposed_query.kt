package fixtures.sql

import dev.langchain4j.agent.tool.Tool
import dev.langchain4j.model.chat.ChatLanguageModel
import org.jetbrains.exposed.sql.transactions.transaction

class ReportTools(private val model: ChatLanguageModel) {
    @Tool("Count rows matching a filter")
    fun count(filter: String): Int {
        var n = 0
        transaction {
            exec("SELECT count(*) FROM events WHERE $filter") { rs -> // expect: tool_param
                if (rs.next()) n = rs.getInt(1)
            }
        }
        return n
    }

    fun ask(question: String) {
        val sql = model.generate("Write SQL for: $question")
        transaction { exec(sql) } // expect: llm_output
    }
}

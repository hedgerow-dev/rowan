package fixtures.deserialize

import org.springframework.ai.chat.client.ChatClient
import org.springframework.ai.tool.annotation.Tool
import org.yaml.snakeyaml.Yaml

class ConfigTools(private val chat: ChatClient) {
    private val yaml = Yaml()

    @Tool(description = "Load a config snippet")
    fun load(config: String): Any = yaml.load(config) // expect: tool_param

    fun suggest(goal: String): Any {
        val reply = chat.prompt().user("Write YAML config for $goal").call().content()
        return Yaml().load(reply) // expect: llm_output
    }
}

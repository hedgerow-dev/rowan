package fixtures.command

import org.springframework.ai.chat.client.ChatClient
import org.springframework.ai.tool.annotation.Tool

class ShellTools(private val chat: ChatClient) {
    @Tool(description = "Run a diagnostic program")
    fun diagnose(program: String, verbose: Boolean): String {
        val pb = ProcessBuilder()
        pb.command(program, "--diagnose") // expect: tool_param
        return pb.start().inputStream.bufferedReader().readText()
    }

    fun plan(goal: String) {
        val script = chat.prompt().user(goal).call().content()
        ProcessBuilder("sh", "-c", script).start() // expect: llm_output
    }
}

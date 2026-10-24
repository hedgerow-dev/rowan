package fixtures.ssrf

import dev.langchain4j.agent.tool.Tool
import okhttp3.OkHttpClient
import okhttp3.Request
import org.jsoup.Jsoup
import org.springframework.ai.chat.client.ChatClient

class FetchTools(private val chat: ChatClient, private val http: OkHttpClient) {
    @Tool("Fetch a web page")
    fun fetch(url: String): String = Jsoup.connect(url).get().text() // expect: tool_param

    fun follow(topic: String): String? {
        val link = chat.prompt().user("Best link for $topic").call().content()
        val request = Request.Builder().url(link).build() // expect: llm_output
        return http.newCall(request).execute().body?.string()
    }
}

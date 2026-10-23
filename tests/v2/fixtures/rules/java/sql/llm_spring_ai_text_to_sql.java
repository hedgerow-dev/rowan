package fixtures.sql;

import dev.langchain4j.data.message.AiMessage;
import dev.langchain4j.model.chat.ChatModel;
import java.util.List;
import java.util.Map;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.jdbc.core.JdbcTemplate;

public class TextToSql {
    private final ChatClient chatClient;
    private final ChatModel lc4j;
    private final JdbcTemplate jdbcTemplate;

    TextToSql(ChatClient chatClient, ChatModel lc4j, JdbcTemplate jdbcTemplate) {
        this.chatClient = chatClient;
        this.lc4j = lc4j;
        this.jdbcTemplate = jdbcTemplate;
    }

    List<Map<String, Object>> ask(String question) {
        String sql = chatClient.prompt().system("Write SQL").user(question).call().content();
        return jdbcTemplate.queryForList(sql); // expect: llm_output
    }

    void cleanup(String request) {
        AiMessage reply = lc4j.chat(List.of()).aiMessage();
        jdbcTemplate.execute(reply.text()); // expect: llm_output
        String filter = lc4j.chat("WHERE clause for: " + request);
        jdbcTemplate.update("DELETE FROM drafts WHERE " + filter); // expect: llm_output
    }
}

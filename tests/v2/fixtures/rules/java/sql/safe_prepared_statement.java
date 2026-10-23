package fixtures.sql;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;
import java.util.Map;
import javax.servlet.http.HttpServletRequest;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.jdbc.core.JdbcTemplate;

// Values bound as parameters are not SQL text.
public class BoundParameters {
    private Connection conn;
    private JdbcTemplate jdbcTemplate;
    private ChatClient chatClient;

    void find(HttpServletRequest request) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM accounts WHERE name = ?");
        ps.setString(1, request.getParameter("name"));
        ps.executeQuery();
        jdbcTemplate.queryForList("SELECT * FROM accounts WHERE name = ?", request.getParameter("name"));
        jdbcTemplate.update("UPDATE accounts SET note = ? WHERE id = 1", request.getHeader("X-Note"));
    }

    List<Map<String, Object>> guess(String question) {
        String guess = chatClient.prompt().user(question).call().content();
        return jdbcTemplate.queryForList("SELECT * FROM products WHERE name = ?", guess);
    }
}

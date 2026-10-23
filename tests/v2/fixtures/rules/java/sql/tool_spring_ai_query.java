package fixtures.sql;

import java.util.List;
import java.util.Map;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.annotation.ToolParam;
import org.springframework.jdbc.core.JdbcTemplate;

public class TicketTools {
    private final JdbcTemplate jdbc;

    TicketTools(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Tool(description = "Look up support tickets matching a filter")
    public List<Map<String, Object>> lookupTickets(@ToolParam(description = "SQL filter") String filter) {
        return jdbc.queryForList("SELECT id, title FROM tickets WHERE " + filter); // expect: tool_param
    }
}

package fixtures.sql;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class PagedController {
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/items")
    public Object items(@RequestParam String limit, @RequestParam Integer offset) {
        int n = Integer.parseInt(limit);
        return jdbcTemplate.queryForList("SELECT * FROM items LIMIT " + n + " OFFSET " + offset);
    }

    @GetMapping("/items/{id}")
    public Map<String, Object> item(@PathVariable long id) {
        return jdbcTemplate.queryForMap("SELECT * FROM items WHERE id = " + id);
    }
}

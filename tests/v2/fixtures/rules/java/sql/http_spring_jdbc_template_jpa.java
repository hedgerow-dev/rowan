package fixtures.sql;

import jakarta.persistence.EntityManager;
import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.*;

@RestController
public class ReportController {
    private final JdbcTemplate jdbcTemplate;
    private final NamedParameterJdbcTemplate named;
    private final JdbcClient jdbcClient;
    private final EntityManager em;

    ReportController(JdbcTemplate jdbcTemplate, NamedParameterJdbcTemplate named, JdbcClient jdbcClient, EntityManager em) {
        this.jdbcTemplate = jdbcTemplate;
        this.named = named;
        this.jdbcClient = jdbcClient;
        this.em = em;
    }

    @GetMapping("/reports")
    public List<Map<String, Object>> reports(@RequestParam String sort, @RequestParam("owner") String owner) {
        jdbcTemplate.update("UPDATE reports SET viewed = 1 WHERE owner = '" + owner + "'"); // expect: http_input
        return this.jdbcTemplate.queryForList("SELECT * FROM reports ORDER BY " + sort); // expect: http_input
    }

    @GetMapping("/reports/{table}")
    public Object byTable(@PathVariable String table) {
        named.queryForList("SELECT * FROM " + table, Map.of()); // expect: http_input
        return jdbcClient.sql("SELECT count(*) FROM " + table).query().singleValue(); // expect: http_input
    }

    @GetMapping("/people")
    public List<?> people(@RequestParam String name) {
        em.createNativeQuery("SELECT * FROM people WHERE name = '" + name + "'").getResultList(); // expect: http_input
        return em.createQuery("FROM Person p WHERE p.name = '" + name + "'").getResultList(); // expect: http_input
    }
}

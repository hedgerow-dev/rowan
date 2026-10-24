package fixtures.sql

import io.ktor.server.application.*
import io.ktor.server.routing.*
import jakarta.persistence.EntityManager
import java.sql.Connection
import javax.servlet.http.HttpServletRequest
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class UserController(private val jdbcTemplate: JdbcTemplate, private val em: EntityManager) {
    @GetMapping("/users")
    fun byName(@RequestParam name: String): List<Map<String, Any>> =
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'") // expect: http_input

    @GetMapping("/orders/{sort}")
    fun orders(@PathVariable sort: String) =
        em.createNativeQuery("SELECT * FROM orders ORDER BY " + sort).resultList // expect: http_input

    fun legacy(request: HttpServletRequest, conn: Connection) {
        val id = request.getParameter("id")
        conn.createStatement().use { it.execute("DELETE FROM t WHERE id = $id") } // expect: http_input
    }
}

fun Application.reports(conn: Connection) {
    routing {
        get("/report/{table}") {
            val table = call.parameters["table"]
            conn.createStatement().executeQuery("SELECT count(*) FROM $table") // expect: http_input
        }
    }
}

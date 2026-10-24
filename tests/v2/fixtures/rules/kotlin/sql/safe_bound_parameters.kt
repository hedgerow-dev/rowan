package fixtures.sql

import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.sql.Connection
import org.jetbrains.exposed.sql.VarCharColumnType
import org.jetbrains.exposed.sql.transactions.transaction
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class SafeController(private val jdbcTemplate: JdbcTemplate, private val conn: Connection) {
    @GetMapping("/users")
    fun byName(@RequestParam name: String): List<Map<String, Any>> {
        val ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?")
        ps.setString(1, name)
        ps.executeQuery()
        transaction {
            exec("SELECT * FROM users WHERE name = ?", listOf(VarCharColumnType() to name))
        }
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
    }

    @GetMapping("/page/{n}")
    fun page(@PathVariable n: Int) = jdbcTemplate.queryForList("SELECT * FROM t LIMIT 10 OFFSET $n")
}

fun Application.limits(conn: Connection) {
    routing {
        get("/top") {
            val limit = call.request.queryParameters["limit"]!!.toInt()
            conn.createStatement().executeQuery("SELECT * FROM t LIMIT $limit")
        }
    }
}

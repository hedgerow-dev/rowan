package fixtures.ssrf

import io.ktor.client.HttpClient
import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.io.File
import java.net.URL
import java.util.UUID
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate

@RestController
class UserProxy(private val restTemplate: RestTemplate) {
    @GetMapping("/users/{id}")
    fun user(@PathVariable id: String): String =
        URL("https://api.example.com/users/$id").readText()

    @GetMapping("/search")
    fun search(@RequestParam q: String): String? {
        val base = System.getenv("API_BASE") ?: "https://api.example.com"
        restTemplate.getForObject("https://api.example.com/search?q={q}", String::class.java, q)
        restTemplate.getForObject(base + "/v1/" + q, String::class.java)
        restTemplate.getForObject(UUID.fromString(q).toString(), String::class.java)
        restTemplate.getForObject(Integer.parseInt(q).toString(), String::class.java)
        return restTemplate.getForObject("https://api.example.com/items/" + q, String::class.java)
    }

    // A File's readText is a file read, not a request.
    @GetMapping("/local")
    fun local(@RequestParam name: String) = File("/srv/" + File(name).name).readText()
}

fun Application.safeProxy(httpClient: HttpClient) {
    routing {
        get("/orders/{id}") {
            val id = call.parameters["id"]
            httpClient.get("https://orders.internal/v1/orders/${id}")
        }
    }
}

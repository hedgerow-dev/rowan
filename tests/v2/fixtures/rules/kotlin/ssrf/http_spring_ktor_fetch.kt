package fixtures.ssrf

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.net.URI
import java.net.URL
import java.net.http.HttpRequest
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate

@RestController
class PreviewController(private val restTemplate: RestTemplate) {
    data class Hook(val target: String)

    @GetMapping("/preview")
    fun preview(@RequestParam url: String): String = URL(url).readText() // expect: http_input

    @PostMapping("/hooks")
    fun hook(@RequestBody hook: Hook) {
        restTemplate.postForObject(hook.target, "ping", String::class.java) // expect: http_input
        HttpRequest.newBuilder().GET().uri(URI.create(hook.target)).build() // expect: http_input
    }
}

fun Application.proxy(httpClient: HttpClient) {
    routing {
        get("/proxy") {
            val target = call.request.queryParameters["to"]!!
            httpClient.get(target) // expect: http_input
        }
        get("/relay") {
            // "/" then "/evil.test/p" is "//evil.test/p", a new authority
            val path = call.request.queryParameters["p"]!!
            httpClient.get(String.format("/%s", path)) // expect: http_input
            httpClient.get("/%s".format(path)) // expect: http_input
        }
        post("/import") {
            data class Import(val feed: String)
            val feed = call.receive<Import>().feed
            URL(feed).openConnection().getInputStream().close() // expect: http_input
        }
    }
}

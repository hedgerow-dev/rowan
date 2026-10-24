package fixtures.command

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import org.apache.commons.exec.CommandLine
import org.springframework.web.bind.annotation.*

@RestController
class BuildController {
    data class Job(val script: String)

    @GetMapping("/version/{tool}")
    fun version(@PathVariable tool: String): String {
        ProcessBuilder(tool, "--version").start() // expect: http_input
        return "ok"
    }

    @GetMapping("/run")
    fun run(@RequestParam("cmdline") cmdline: String) = CommandLine.parse(cmdline) // expect: http_input

    @PostMapping("/jobs")
    suspend fun job(@RequestBody body: Job, @RequestHeader(value = "X-Hook", required = false) hook: String?) {
        ProcessBuilder(listOf("cmd.exe", "/c", body.script)).start() // expect: http_input
        val pb = ProcessBuilder()
        pb.command("bash", "-c", hook) // expect: http_input
        pb.start()
    }
}

fun Application.shell() {
    routing {
        get("/ping") {
            val host = call.request.queryParameters["host"] ?: "localhost"
            Runtime.getRuntime().exec("ping -c 1 $host") // expect: http_input
        }
        post("/script") {
            val script = call.receiveText()
            Runtime.getRuntime().exec(arrayOf("/bin/sh", "-c", script)) // expect: http_input
        }
    }
}

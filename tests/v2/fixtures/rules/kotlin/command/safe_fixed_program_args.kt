package fixtures.command

import io.ktor.server.application.*
import io.ktor.server.routing.*
import org.springframework.web.bind.annotation.*

@RestController
class ProcessControl {
    // Input as an argument of a fixed program, with no shell, is not command injection.
    @GetMapping("/grep")
    fun grep(@RequestParam pattern: String): String {
        ProcessBuilder("grep", "-r", pattern, "/srv/data").start()
        ProcessBuilder(listOf("git", "log", "--author", pattern)).start()
        Runtime.getRuntime().exec(arrayOf("ls", "-l", pattern))
        return "ok"
    }

    // A number-typed parameter cannot carry a payload.
    @GetMapping("/listen/{port}")
    fun listen(@PathVariable port: Int, @RequestParam timeout: Long?) {
        Runtime.getRuntime().exec("nc -l $port -w $timeout")
    }
}

fun Application.kill() {
    routing {
        post("/kill") {
            val pid = call.parameters["pid"]!!.toInt()
            Runtime.getRuntime().exec("kill -9 $pid")
            val secs = call.request.queryParameters["secs"].orEmpty()
            ProcessBuilder("sh", "-c", "sleep " + secs.toLongOrNull()).start()
        }
    }
}

package fixtures.path

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.io.FileInputStream
import java.nio.file.Files
import java.nio.file.Paths
import org.springframework.core.io.FileSystemResource
import org.springframework.web.bind.annotation.*
import org.springframework.web.multipart.MultipartFile

@RestController
class DownloadController {
    @GetMapping("/files")
    fun read(@RequestParam name: String): String = File("/srv/files", name).readText() // expect: http_input

    @GetMapping("/raw/{name}")
    fun raw(@PathVariable name: String): ByteArray {
        val path = Paths.get("/srv/files").resolve(name)
        return Files.readAllBytes(path) // expect: http_input
    }

    @PostMapping("/upload")
    fun upload(@RequestParam("file") file: MultipartFile) {
        file.transferTo(File("/srv/uploads/" + file.originalFilename)) // expect: http_input
    }

    @GetMapping("/resource")
    fun resource(@RequestParam location: String) = FileSystemResource(location) // expect: http_input
}

fun Application.files() {
    routing {
        get("/logs/{name}") {
            val log = File("/var/log/app", call.parameters["name"]!!)
            log.forEachLine { println(it) } // expect: http_input
            call.respondFile(log) // expect: http_input
        }
        delete("/cache") {
            val dir = call.request.queryParameters["dir"]
            File(dir).deleteRecursively() // expect: http_input
            FileInputStream("/tmp/$dir/index").close() // expect: http_input
        }
    }
}

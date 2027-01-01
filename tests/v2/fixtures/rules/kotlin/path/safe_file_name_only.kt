package fixtures.path

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.File
import java.io.InputStream
import java.util.HexFormat
import java.util.UUID
import org.apache.commons.codec.digest.DigestUtils
import org.apache.commons.io.FilenameUtils
import org.springframework.web.bind.annotation.*

@RestController
class SafeDownloads {
    @GetMapping("/files")
    fun read(@RequestParam name: String): String = File("/srv/files", File(name).name).readText()

    @GetMapping("/doc")
    fun doc(@RequestParam name: String): ByteArray =
        File("/srv/docs/" + FilenameUtils.getName(name)).readBytes()

    @GetMapping("/by-id")
    fun byId(@RequestParam id: String): String {
        val uid = UUID.fromString(id).toString()
        val num = id.toInt()
        val digest = DigestUtils.sha256Hex(id)
        val hex = HexFormat.of().formatHex(id.toByteArray())
        return File("/srv/docs/${uid}_${num}_${digest}_${hex}").readText()
    }

    // Reading the request body is not a file operation, and an existence check reads nothing.
    @PostMapping("/echo")
    fun echo(body: InputStream, @RequestParam name: String): Boolean {
        body.readBytes()
        return File(name).exists()
    }
}

fun Application.safeFiles() {
    routing {
        post("/upload") {
            val bytes = call.receiveStream().readBytes()
            File("/srv/uploads/fixed.bin").writeBytes(bytes)
        }
    }
}

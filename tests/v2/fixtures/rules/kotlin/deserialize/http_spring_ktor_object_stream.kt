package fixtures.deserialize

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.module.kotlin.readValue
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.ObjectInputStream
import java.util.Base64
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

@RestController
class SessionController {
    @PostMapping("/session")
    fun restore(@RequestBody blob: String): Any? {
        val bytes = Base64.getDecoder().decode(blob)
        return ObjectInputStream(bytes.inputStream()).use { it.readObject() } // expect: http_input
    }

    fun legacy(request: HttpServletRequest): Any? {
        val ois = ObjectInputStream(request.inputStream)
        return ois.readObject() // expect: http_input
    }

    @PostMapping("/events")
    fun events(@RequestBody json: String): Any {
        val mapper = ObjectMapper().apply { activateDefaultTyping(polymorphicTypeValidator) }
        return mapper.readValue<Any>(json) // expect: http_input
    }
}

fun Application.state() {
    routing {
        post("/state") {
            val stream = call.receiveStream()
            ObjectInputStream(stream).readObject() // expect: http_input
        }
    }
}

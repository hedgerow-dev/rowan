package fixtures.deserialize

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.module.kotlin.readValue
import java.io.ObjectInputFilter
import java.io.ObjectInputStream
import kotlinx.serialization.json.Json
import org.springframework.web.bind.annotation.*
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

@RestController
class SafeController {
    data class Order(val id: String)

    private val yaml = Yaml(SafeConstructor(LoaderOptions()))
    private val mapper = ObjectMapper()

    @PostMapping("/order")
    fun order(@RequestBody body: String): Order {
        mapper.readValue<Order>(body)
        yaml.load<Any>(body)
        return Json.decodeFromString<Order>(body)
    }

    @PostMapping("/blob")
    fun blob(@RequestBody body: ByteArray): Any? {
        val filter = ObjectInputFilter.Config.createFilter("fixtures.Order;!*")
        ObjectInputStream(body.inputStream()).use {
            it.objectInputFilter = filter
            return it.readObject()
        }
    }
}

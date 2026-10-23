package fixtures.deserialize;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.Yaml;

@RestController
public class ConfigController {
    private final Yaml yaml = new Yaml();

    @PostMapping("/config")
    public Object load(@RequestBody String body) {
        return yaml.load(body); // expect: http_input
    }

    @PostMapping("/config/typed")
    public Object loadAs(@RequestBody String body) {
        return new Yaml().loadAs(body, Map.class); // expect: http_input
    }

    @PostMapping("/events")
    public Object event(@RequestBody String json) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(mapper.getPolymorphicTypeValidator());
        return mapper.readValue(json, Object.class); // expect: http_input
    }
}

package fixtures.deserialize;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@RestController
public class SafeDecoders {
    private final Yaml safeYaml = new Yaml(new SafeConstructor(new LoaderOptions()));
    private final ObjectMapper mapper = new ObjectMapper();

    record Order(String id, int quantity) {}

    void restore(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("fixtures.Session;!*"));
        in.readObject();
    }

    @PostMapping("/safe/config")
    public Object config(@RequestBody String body) {
        Yaml local = new Yaml(new SafeConstructor(new LoaderOptions()));
        local.load(body);
        return safeYaml.load(body);
    }

    @PostMapping("/safe/orders")
    public Order order(@RequestBody String json) throws Exception {
        // Typed binding without default typing.
        return mapper.readValue(json, Order.class);
    }
}

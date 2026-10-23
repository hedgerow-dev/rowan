package fixtures.deserialize;

import org.springframework.ai.tool.annotation.Tool;
import org.yaml.snakeyaml.Yaml;

public class PipelineTools {
    @Tool(description = "Load a pipeline definition written in YAML")
    public String loadPipeline(String definition) {
        Yaml parser = new Yaml();
        Object pipeline = parser.load(definition); // expect: tool_param
        return String.valueOf(pipeline);
    }
}

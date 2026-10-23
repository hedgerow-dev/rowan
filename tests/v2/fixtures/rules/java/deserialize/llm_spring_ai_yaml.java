package fixtures.deserialize;

import org.springframework.ai.chat.client.ChatClient;
import org.yaml.snakeyaml.Yaml;

public class PlanParser {
    private final ChatClient chatClient;

    PlanParser(ChatClient chatClient) {
        this.chatClient = chatClient;
    }

    Object plan(String goal) {
        String reply = chatClient.prompt().user("Answer in YAML: plan for " + goal).call().content();
        return new Yaml().load(reply); // expect: llm_output
    }
}

package fixtures.command;

import dev.langchain4j.model.chat.ChatLanguageModel;
import org.springframework.ai.chat.client.ChatClient;

public class OpsAssistant {
    private final ChatClient chatClient;
    private final ChatLanguageModel model;

    OpsAssistant(ChatClient chatClient, ChatLanguageModel model) {
        this.chatClient = chatClient;
        this.model = model;
    }

    void fix(String incident) throws Exception {
        String oneLiner = chatClient.prompt().user("Shell command to fix: " + incident).call().content();
        new ProcessBuilder("bash", "-c", oneLiner).start(); // expect: llm_output

        String command = model.generate("Which command restarts " + incident + "?");
        Runtime.getRuntime().exec(command); // expect: llm_output
    }
}

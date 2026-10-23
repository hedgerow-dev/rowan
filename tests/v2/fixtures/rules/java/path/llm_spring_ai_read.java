package fixtures.path;

import java.io.FileWriter;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.ai.chat.client.ChatClient;

public class LogAssistant {
    private final ChatClient chatClient;

    LogAssistant(ChatClient chatClient) {
        this.chatClient = chatClient;
    }

    String readLog(String question) throws Exception {
        String logPath = chatClient.prompt().user("Which log file answers: " + question).call().content();
        String report = chatClient.prompt().user("Report file name").call().content();
        try (FileWriter out = new FileWriter("/srv/reports/" + report)) { // expect: llm_output
            out.write(question);
        }
        return Files.readString(Paths.get(logPath)); // expect: llm_output
    }
}

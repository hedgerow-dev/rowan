package fixtures.code;

import org.graalvm.polyglot.Context;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.expression.Expression;
import org.springframework.expression.spel.standard.SpelExpressionParser;

public class AssistantEvaluator {
    private final ChatClient chatClient;
    private final SpelExpressionParser parser = new SpelExpressionParser();

    AssistantEvaluator(ChatClient chatClient) {
        this.chatClient = chatClient;
    }

    Object compute(String question) {
        String answer = chatClient.prompt()
                .user("Write a SpEL expression that computes: " + question)
                .call()
                .content();
        Expression expression = parser.parseExpression(answer); // expect: llm_output
        return expression.getValue();
    }

    Object script(String task) {
        String js = chatClient.prompt().user("Write JavaScript to " + task).call().content();
        try (Context context = Context.create("js")) {
            return context.eval("js", js).asString(); // expect: llm_output
        }
    }
}

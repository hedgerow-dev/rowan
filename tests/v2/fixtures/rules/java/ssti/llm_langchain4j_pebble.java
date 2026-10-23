package fixtures.ssti;

import dev.langchain4j.model.chat.ChatLanguageModel;
import io.pebbletemplates.pebble.PebbleEngine;
import io.pebbletemplates.pebble.template.PebbleTemplate;

public class ReportWriter {
    private final ChatLanguageModel model;
    private final PebbleEngine pebble = new PebbleEngine.Builder().build();

    ReportWriter(ChatLanguageModel model) {
        this.model = model;
    }

    PebbleTemplate layout(String topic) {
        String layout = model.generate("Write a Pebble template for a report on " + topic);
        return pebble.getLiteralTemplate(layout); // expect: llm_output
    }
}

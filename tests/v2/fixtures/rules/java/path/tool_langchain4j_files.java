package fixtures.path;

import cn.hutool.core.io.FileUtil;
import dev.langchain4j.agent.tool.P;
import dev.langchain4j.agent.tool.Tool;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.apache.commons.io.FileUtils;

public class NoteTools {
    private static final Path NOTES = Paths.get("/srv/notes");

    @Tool("Read a note")
    public String readNote(@P("file name") String fileName) throws Exception {
        return Files.readString(NOTES.resolve(fileName)); // expect: tool_param
    }

    @Tool("Save a note")
    public void saveNote(String fileName, String text) throws Exception {
        Files.writeString(Paths.get("/srv/notes", fileName), text); // expect: tool_param
        FileUtils.writeStringToFile(new java.io.File("/srv/backup/" + fileName), text, "UTF-8"); // expect: tool_param
        FileUtil.writeUtf8String(text, "/srv/mirror/" + fileName); // expect: tool_param
    }
}

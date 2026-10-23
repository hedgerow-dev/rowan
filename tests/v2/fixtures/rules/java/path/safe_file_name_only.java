package fixtures.path;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class SafeUploads {
    @PostMapping("/safe-upload")
    public void upload(@RequestParam("file") MultipartFile file) throws Exception {
        String name = FilenameUtils.getName(file.getOriginalFilename());
        file.transferTo(new File("/srv/uploads", name));
        // A stream copied to a fixed path: the stream is content, not a path.
        Files.copy(file.getInputStream(), Paths.get("/srv/uploads/latest.bin"));
    }

    @GetMapping("/safe-read")
    public String read(@RequestParam String path) throws Exception {
        Path leaf = Paths.get(path).getFileName();
        return Files.readString(Paths.get("/srv/files").resolve(leaf));
    }
}

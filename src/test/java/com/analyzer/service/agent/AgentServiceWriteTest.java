package com.analyzer.service.agent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Model-supplied paths of the project generator must never leave the chosen folder. */
class AgentServiceWriteTest {
    @TempDir Path temp;

    @Test void writesNewFileInsideTarget() throws Exception {
        Path target = temp.resolve("project");
        Path written = AgentService.writeGeneratedFile(target, "src/main/java/App.java", "class App {}");
        assertTrue(written.startsWith(target.toRealPath()));
        assertEquals("class App {}", Files.readString(written, StandardCharsets.UTF_8));
    }

    @Test void rejectsParentDirectoryEscapes() {
        Path target = temp.resolve("project");
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "../evil.txt", "x"));
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "a/../../evil.txt", "x"));
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "..", "x"));
        assertFalse(Files.exists(temp.resolve("evil.txt")));
    }

    @Test void rejectsAbsoluteAndDrivePaths() {
        Path target = temp.resolve("project");
        String outside = temp.resolve("outside.txt").toAbsolutePath().toString();
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, outside, "x"));
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "/etc/evil", "x"));
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "C:evil.txt", "x"));
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, " ", "x"));
        assertFalse(Files.exists(temp.resolve("outside.txt")));
    }

    @Test void neverOverwritesExistingFile() throws Exception {
        Path target = temp.resolve("project");
        AgentService.writeGeneratedFile(target, "pom.xml", "original");
        assertThrows(FileAlreadyExistsException.class,
                () -> AgentService.writeGeneratedFile(target, "pom.xml", "replaced"));
        assertEquals("original", Files.readString(target.resolve("pom.xml"), StandardCharsets.UTF_8));
    }

    @Test void rejectsSymlinkedParentLeadingOutside() throws Exception {
        Path target = Files.createDirectories(temp.resolve("project"));
        Path outside = Files.createDirectories(temp.resolve("outside"));
        try {
            Files.createSymbolicLink(target.resolve("link"), outside);
        } catch (IOException | UnsupportedOperationException ex) {
            assumeTrue(false, "symbolic links are not available on this system");
        }
        assertThrows(IOException.class, () -> AgentService.writeGeneratedFile(target, "link/evil.txt", "x"));
        assertFalse(Files.exists(outside.resolve("evil.txt")));
    }
}

package com.benchmark.diversevul;

import com.benchmark.diversevul.config.ExtractorConfig;
import com.benchmark.diversevul.service.DatasetProcessor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class DatasetExtractorAppTest {

    @Test
    void testCountLines() {
        assertEquals(0, DatasetProcessor.countLines(null));
        assertEquals(0, DatasetProcessor.countLines(""));
        assertEquals(1, DatasetProcessor.countLines("int a = 5;"));
        assertEquals(1, DatasetProcessor.countLines("int a = 5;\n"));
        assertEquals(2, DatasetProcessor.countLines("int a = 5;\nreturn a;"));
        assertEquals(2, DatasetProcessor.countLines("int a = 5;\r\nreturn a;\r\n"));

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 25; i++) {
            sb.append("line ").append(i).append("\n");
        }
        assertEquals(25, DatasetProcessor.countLines(sb.toString()));
    }

    @Test
    void testNormalizeCwe() {
        assertEquals("cwe787", DatasetProcessor.normalizeCwe("CWE-787"));
        assertEquals("cwe20", DatasetProcessor.normalizeCwe("cwe-20"));
        assertEquals("cwe119", DatasetProcessor.normalizeCwe("CWE119"));
        assertEquals("cwe264", DatasetProcessor.normalizeCwe("CWE-264"));
        assertNull(DatasetProcessor.normalizeCwe(null));
        assertNull(DatasetProcessor.normalizeCwe("   "));
    }

    @Test
    void testExtractPrimaryNormalizedCwe() {
        assertEquals("cwe119", DatasetProcessor.extractPrimaryNormalizedCwe(List.of("CWE-119", "CWE-787")));
        assertEquals("cwe787", DatasetProcessor.extractPrimaryNormalizedCwe(List.of("CWE-787")));
        assertNull(DatasetProcessor.extractPrimaryNormalizedCwe(List.of()));
        assertNull(DatasetProcessor.extractPrimaryNormalizedCwe(null));
    }

    @Test
    void testProcessEndToEndWithFilteringAndNaming(@TempDir Path tempDir) throws IOException {
        Path inputJsonl = tempDir.resolve("sample.jsonl");
        Path outputDir = tempDir.resolve("output_dataset");

        // Helper to generate N lines of C code
        String code15Lines = "int func() {\n" + "    int x = 0;\n".repeat(13) + "    return x;\n}\n";
        String code5Lines = "int small() {\n    return 0;\n}\n"; // < 10 lines, should be skipped
        String code200Lines = "int huge() {\n" + "    int y = 1;\n".repeat(198) + "    return y;\n}\n"; // > 150 lines, skipped

        // Place skipped lines first so they are processed before quotas (2 vuln, 2 clean) are met
        String jsonLines = String.join("\n",
                // Too short (5 lines) - should be skipped
                "{\"func\": " + escapeJson(code5Lines) + ", \"target\": 1, \"cwe\": [\"CWE-787\"]}",
                // Too huge (200 lines) - should be skipped
                "{\"func\": " + escapeJson(code200Lines) + ", \"target\": 0, \"cwe\": [\"CWE-787\"]}",
                // Missing CWE - should be skipped
                "{\"func\": " + escapeJson(code15Lines) + ", \"target\": 1, \"cwe\": []}",
                // Vulnerable valid #1 (15 lines, CWE-787)
                "{\"func\": " + escapeJson(code15Lines) + ", \"target\": 1, \"cwe\": [\"CWE-787\"]}",
                // Clean valid #1 (15 lines, CWE-787)
                "{\"func\": " + escapeJson(code15Lines) + ", \"target\": 0, \"cwe\": [\"CWE-787\"]}",
                // Vulnerable valid #2 (15 lines, CWE-119)
                "{\"func\": " + escapeJson(code15Lines) + ", \"target\": 1, \"cwe\": [\"CWE-119\"]}",
                // Clean valid #2 (15 lines, CWE-119)
                "{\"func\": " + escapeJson(code15Lines) + ", \"target\": 0, \"cwe\": [\"CWE-119\"]}"
        );

        Files.writeString(inputJsonl, jsonLines);

        ExtractorConfig config = ExtractorConfig.parse(new String[]{
                "-i", inputJsonl.toString(),
                "-o", outputDir.toString(),
                "-v", "2",
                "-c", "2",
                "--min-lines", "10",
                "--max-lines", "150"
        });

        DatasetProcessor processor = new DatasetProcessor(config);
        DatasetProcessor.ExtractionResult result = processor.process(null);

        assertEquals(2, result.savedVulnCount());
        assertEquals(2, result.savedCleanCount());
        assertEquals(4, result.getTotalSaved());
        assertEquals(1, result.skippedTooShort());
        assertEquals(1, result.skippedTooLong());
        assertEquals(1, result.skippedMissingCwe());

        // Check file naming convention
        assertTrue(Files.exists(outputDir.resolve("vuln_cwe787_01.c")));
        assertTrue(Files.exists(outputDir.resolve("clean_cwe787_01.c")));
        assertTrue(Files.exists(outputDir.resolve("vuln_cwe119_01.c")));
        assertTrue(Files.exists(outputDir.resolve("clean_cwe119_01.c")));

        // Check manifest
        Path manifest = outputDir.resolve("manifest.csv");
        assertTrue(Files.exists(manifest));
        List<String> manifestLines = Files.readAllLines(manifest);
        assertEquals(5, manifestLines.size()); // header + 4 rows
    }

    private static String escapeJson(String s) {
        return "\"" + s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t") + "\"";
    }
}

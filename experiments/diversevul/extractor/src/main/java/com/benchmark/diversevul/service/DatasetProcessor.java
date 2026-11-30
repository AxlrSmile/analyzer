package com.benchmark.diversevul.service;

import com.benchmark.diversevul.config.ExtractorConfig;
import com.benchmark.diversevul.model.CweStats;
import com.benchmark.diversevul.model.DiverseVulRecord;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * High-performance streaming processor for the DiverseVul dataset.
 */
public class DatasetProcessor {

    private static final Pattern CWE_NUM_PATTERN = Pattern.compile("(?i)cwe-?(\\d+)");
    private final ExtractorConfig config;
    private final ObjectMapper objectMapper;

    // Counters
    private long totalLinesRead = 0;
    private long skippedTooShort = 0;
    private long skippedTooLong = 0;
    private long skippedMissingCwe = 0;
    private long skippedInvalidJson = 0;
    private long skippedQuotaReached = 0;
    private long skippedMaxPerCwe = 0;

    private int savedVulnCount = 0;
    private int savedCleanCount = 0;

    // Per-CWE file index tracking: key is e.g. "vuln_cwe787" or "clean_cwe787"
    private final Map<String, AtomicInteger> categoryCweIndexMap = new ConcurrentHashMap<>();

    // Statistics breakdown by CWE
    private final Map<String, CweStats> cweStatsMap = new TreeMap<>();

    // Manifest list
    private final List<DiverseVulRecord> savedRecords = new ArrayList<>();

    public DatasetProcessor(ExtractorConfig config) {
        this.config = config;
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Executes the extraction workflow with a progress listener.
     */
    public ExtractionResult process(Consumer<ProgressUpdate> progressConsumer) throws IOException {
        Path inputPath = config.getInputFile();
        Path outputDir = config.getOutputDir();

        if (!Files.exists(inputPath)) {
            throw new IllegalArgumentException("Dataset input file does not exist: " + inputPath.toAbsolutePath());
        }

        Files.createDirectories(outputDir);

        long startTime = System.currentTimeMillis();
        long lastProgressReportTime = startTime;

        try (BufferedReader reader = Files.newBufferedReader(inputPath, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                totalLinesRead++;

                // Stop early when both quotas are reached
                if (isCompleted()) {
                    break;
                }

                if (line.isBlank()) {
                    continue;
                }

                processLine(line, outputDir);

                // Periodic progress report (every 1000 lines or every 1000ms)
                long now = System.currentTimeMillis();
                if (progressConsumer != null && (totalLinesRead % 1000 == 0 || now - lastProgressReportTime >= 1000)) {
                    progressConsumer.accept(createProgressUpdate(now - startTime));
                    lastProgressReportTime = now;
                }
            }
        }

        // Final progress report
        if (progressConsumer != null) {
            progressConsumer.accept(createProgressUpdate(System.currentTimeMillis() - startTime));
        }

        // Write benchmark manifest
        writeManifest(outputDir);

        long totalDurationMs = System.currentTimeMillis() - startTime;
        return new ExtractionResult(
                totalLinesRead,
                savedVulnCount,
                savedCleanCount,
                skippedTooShort,
                skippedTooLong,
                skippedMissingCwe,
                skippedInvalidJson,
                skippedQuotaReached,
                skippedMaxPerCwe,
                new ArrayList<>(cweStatsMap.values()),
                totalDurationMs,
                outputDir
        );
    }

    private void processLine(String line, Path outputDir) {
        JsonNode rootNode;
        try {
            rootNode = objectMapper.readTree(line);
        } catch (Exception e) {
            skippedInvalidJson++;
            return;
        }

        JsonNode targetNode = rootNode.get("target");
        JsonNode funcNode = rootNode.get("func");

        if (targetNode == null || funcNode == null || !targetNode.isNumber() || !funcNode.isTextual()) {
            skippedInvalidJson++;
            return;
        }

        int target = targetNode.asInt();
        if (target != 0 && target != 1) {
            return;
        }

        // Check if category quota is already met
        if (target == 1 && savedVulnCount >= config.getTargetVulnCount()) {
            skippedQuotaReached++;
            return;
        }
        if (target == 0 && savedCleanCount >= config.getTargetCleanCount()) {
            skippedQuotaReached++;
            return;
        }

        String funcCode = funcNode.asText();
        int lineCount = countLines(funcCode);

        // Filter function length
        if (lineCount < config.getMinLines()) {
            skippedTooShort++;
            return;
        }
        if (lineCount > config.getMaxLines()) {
            skippedTooLong++;
            return;
        }

        // Parse and normalize CWE
        List<String> rawCweList = extractRawCweList(rootNode.get("cwe"));
        String normalizedCwe = extractPrimaryNormalizedCwe(rawCweList);

        if (normalizedCwe == null) {
            if (config.isRequireCwe()) {
                skippedMissingCwe++;
                return;
            } else {
                normalizedCwe = config.getFallbackCwe();
            }
        }

        // Check max per CWE category limit if configured
        if (config.getMaxPerCwe() > 0) {
            CweStats stats = cweStatsMap.get(normalizedCwe);
            if (stats != null) {
                int currentCatCount = (target == 1) ? stats.getVulnCount() : stats.getCleanCount();
                if (currentCatCount >= config.getMaxPerCwe()) {
                    skippedMaxPerCwe++;
                    return;
                }
            }
        }

        // Generate target filename
        String prefix = (target == 1) ? "vuln" : "clean";
        String key = prefix + "_" + normalizedCwe;
        AtomicInteger indexCounter = categoryCweIndexMap.computeIfAbsent(key, k -> new AtomicInteger(1));

        int index = indexCounter.getAndIncrement();
        String fileName = String.format("%s_%s_%02d.c", prefix, normalizedCwe, index);
        Path targetFile = outputDir.resolve(fileName);

        // Avoid accidental overwrites if file exists on disk
        while (Files.exists(targetFile)) {
            index = indexCounter.getAndIncrement();
            fileName = String.format("%s_%s_%02d.c", prefix, normalizedCwe, index);
            targetFile = outputDir.resolve(fileName);
        }

        // Write source code to file
        try {
            String codeToWrite = funcCode.endsWith("\n") ? funcCode : funcCode + "\n";
            Files.writeString(targetFile, codeToWrite, StandardCharsets.UTF_8);
        } catch (IOException e) {
            System.err.println("Error saving file " + fileName + ": " + e.getMessage());
            return;
        }

        // Update statistics
        CweStats stats = cweStatsMap.computeIfAbsent(normalizedCwe, CweStats::new);
        if (target == 1) {
            savedVulnCount++;
            stats.incrementVuln();
        } else {
            savedCleanCount++;
            stats.incrementClean();
        }

        // Collect metadata for manifest
        String project = rootNode.has("project") ? rootNode.get("project").asText("") : "";
        String commitId = rootNode.has("commit_id") ? rootNode.get("commit_id").asText("") : "";
        String message = rootNode.has("message") ? rootNode.get("message").asText("").replace("\n", " ").trim() : "";

        DiverseVulRecord record = new DiverseVulRecord(
                fileName,
                funcCode,
                target,
                normalizedCwe,
                rawCweList,
                lineCount,
                project,
                commitId,
                message
        );
        savedRecords.add(record);
    }

    public boolean isCompleted() {
        return savedVulnCount >= config.getTargetVulnCount()
                && savedCleanCount >= config.getTargetCleanCount();
    }

    private void writeManifest(Path outputDir) {
        Path manifestPath = outputDir.resolve("manifest.csv");
        try (BufferedWriter writer = Files.newBufferedWriter(manifestPath, StandardCharsets.UTF_8)) {
            writer.write("filename,target,category,cwe,lines,project,commit_id\n");
            for (DiverseVulRecord r : savedRecords) {
                String category = r.isVulnerable() ? "vulnerable" : "clean";
                String project = escapeCsv(r.project());
                String commit = escapeCsv(r.commitId());
                writer.write(String.format("%s,%d,%s,%s,%d,%s,%s\n",
                        r.fileName(),
                        r.target(),
                        category,
                        r.normalizedCwe(),
                        r.lineCount(),
                        project,
                        commit
                ));
            }
        } catch (IOException e) {
            System.err.println("Warning: Failed to write manifest.csv: " + e.getMessage());
        }
    }

    private String escapeCsv(String val) {
        if (val == null) return "";
        if (val.contains(",") || val.contains("\"") || val.contains("\n")) {
            return "\"" + val.replace("\"", "\"\"") + "\"";
        }
        return val;
    }

    private ProgressUpdate createProgressUpdate(long elapsedMs) {
        return new ProgressUpdate(
                totalLinesRead,
                savedVulnCount,
                config.getTargetVulnCount(),
                savedCleanCount,
                config.getTargetCleanCount(),
                skippedTooShort + skippedTooLong,
                skippedMissingCwe,
                elapsedMs
        );
    }

    /**
     * Counts lines accurately for C/C++ function text.
     */
    public static int countLines(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        return (int) text.lines().count();
    }

    /**
     * Extracts raw CWE strings from JSON node.
     */
    public static List<String> extractRawCweList(JsonNode cweNode) {
        List<String> list = new ArrayList<>();
        if (cweNode == null || cweNode.isNull()) {
            return list;
        }
        if (cweNode.isArray()) {
            for (JsonNode item : cweNode) {
                if (item.isTextual() && !item.asText().isBlank()) {
                    list.add(item.asText().trim());
                }
            }
        } else if (cweNode.isTextual() && !cweNode.asText().isBlank()) {
            list.add(cweNode.asText().trim());
        }
        return list;
    }

    /**
     * Normalizes CWE identifier, e.g. "CWE-787" -> "cwe787".
     */
    public static String normalizeCwe(String rawCwe) {
        if (rawCwe == null || rawCwe.isBlank()) {
            return null;
        }
        Matcher matcher = CWE_NUM_PATTERN.matcher(rawCwe);
        if (matcher.find()) {
            return "cwe" + matcher.group(1);
        }
        String cleaned = rawCwe.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
        return cleaned.isEmpty() ? null : cleaned;
    }

    /**
     * Extracts the primary normalized CWE from list.
     */
    public static String extractPrimaryNormalizedCwe(List<String> rawCweList) {
        if (rawCweList == null || rawCweList.isEmpty()) {
            return null;
        }
        for (String raw : rawCweList) {
            String norm = normalizeCwe(raw);
            if (norm != null) {
                return norm;
            }
        }
        return null;
    }

    // Records for progress and results
    public record ProgressUpdate(
            long linesRead,
            int savedVuln,
            int targetVuln,
            int savedClean,
            int targetClean,
            long skippedLinesFilter,
            long skippedNoCwe,
            long elapsedMs
    ) {}

    public record ExtractionResult(
            long totalLinesRead,
            int savedVulnCount,
            int savedCleanCount,
            long skippedTooShort,
            long skippedTooLong,
            long skippedMissingCwe,
            long skippedInvalidJson,
            long skippedQuotaReached,
            long skippedMaxPerCwe,
            List<CweStats> cweStatsList,
            long totalDurationMs,
            Path outputDir
    ) {
        public int getTotalSaved() {
            return savedVulnCount + savedCleanCount;
        }
    }
}

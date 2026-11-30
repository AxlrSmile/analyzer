package com.benchmark.diversevul;

import com.benchmark.diversevul.config.ExtractorConfig;
import com.benchmark.diversevul.model.CweStats;
import com.benchmark.diversevul.service.DatasetProcessor;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Main console application to slice and extract a balanced SAST benchmark dataset from DiverseVul.
 */
public class DatasetExtractorApp {

    public static void main(String[] args) {
        // Set standard locale and encoding compatibility
        Locale.setDefault(Locale.US);

        ExtractorConfig config = ExtractorConfig.parse(args);

        if (config.isHelpRequested()) {
            ExtractorConfig.printHelp();
            System.exit(0);
        }

        printBanner(config);

        if (!Files.exists(config.getInputFile())) {
            System.err.println("\n[ERROR] Input dataset file not found: " + config.getInputFile().toAbsolutePath());
            System.err.println("Please specify the correct path using: java -jar extractor.jar -i <path_to_jsonl>");
            System.exit(1);
        }

        try {
            DatasetProcessor processor = new DatasetProcessor(config);

            System.out.println("[INFO] Processing dataset stream line-by-line...");
            long lastPrintTime = 0;

            DatasetProcessor.ExtractionResult result = processor.process(update -> {
                // Print progress periodically
                double seconds = Math.max(0.001, update.elapsedMs() / 1000.0);
                long speed = (long) (update.linesRead() / seconds);

                String vulnStatus = String.format("%d/%d", update.savedVuln(), update.targetVuln());
                if (update.savedVuln() >= update.targetVuln()) vulnStatus += " (OK)";

                String cleanStatus = String.format("%d/%d", update.savedClean(), update.targetClean());
                if (update.savedClean() >= update.targetClean()) cleanStatus += " (OK)";

                System.out.printf(
                        "\r[PROGRESS] Read: %,d lines | Vuln: %-12s | Clean: %-12s | Filtered: %,d | Speed: %,d lines/s",
                        update.linesRead(),
                        vulnStatus,
                        cleanStatus,
                        update.skippedLinesFilter() + update.skippedNoCwe(),
                        speed
                );
                System.out.flush();
            });

            // Newline after progress loop
            System.out.println("\n");

            printSummary(result, config);

        } catch (Exception e) {
            System.err.println("\n[ERROR] Dataset processing failed: " + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static void printBanner(ExtractorConfig config) {
        System.out.println("================================================================================");
        System.out.println("           DiverseVul Dataset Extractor & SAST Benchmark Generator              ");
        System.out.println("================================================================================");
        System.out.printf("  Input File:         %s%n", config.getInputFile().toAbsolutePath());
        System.out.printf("  Output Directory:   %s%n", config.getOutputDir().toAbsolutePath());
        System.out.printf("  Target Balanced:    %d Vulnerable (target=1) + %d Clean (target=0) = %d Total%n",
                config.getTargetVulnCount(), config.getTargetCleanCount(), config.getTotalTargetCount());
        System.out.printf("  Function Filter:    %d to %d lines%n", config.getMinLines(), config.getMaxLines());
        System.out.printf("  Naming Convention:  vuln_<cwe_id>_<index>.c / clean_<cwe_id>_<index>.c%n");
        if (config.getMaxPerCwe() > 0) {
            System.out.printf("  Max Per CWE Cap:    %d samples per category%n", config.getMaxPerCwe());
        }
        System.out.println("================================================================================\n");
    }

    private static void printSummary(DatasetProcessor.ExtractionResult result, ExtractorConfig config) {
        System.out.println("================================================================================");
        System.out.println("                           EXTRACTION COMPLETED                                 ");
        System.out.println("================================================================================");
        System.out.printf("  Total lines read from file:       %,d%n", result.totalLinesRead());
        System.out.printf("  Vulnerable files saved (target=1): %,d / %,d%n", result.savedVulnCount(), config.getTargetVulnCount());
        System.out.printf("  Clean files saved (target=0):      %,d / %,d%n", result.savedCleanCount(), config.getTargetCleanCount());
        System.out.printf("  Total C/C++ files generated:      %,d / %,d%n", result.getTotalSaved(), config.getTotalTargetCount());
        System.out.println("--------------------------------------------------------------------------------");
        System.out.println("  Filter & Skip Statistics:");
        System.out.printf("    - Skipped (too short < %d lines): %,d%n", config.getMinLines(), result.skippedTooShort());
        System.out.printf("    - Skipped (too long > %d lines):  %,d%n", config.getMaxLines(), result.skippedTooLong());
        System.out.printf("    - Skipped (missing/empty CWE):     %,d%n", result.skippedMissingCwe());
        if (result.skippedMaxPerCwe() > 0) {
            System.out.printf("    - Skipped (exceeded CWE cap):      %,d%n", result.skippedMaxPerCwe());
        }
        System.out.printf("    - Skipped (category quota reached):%,d%n", result.skippedQuotaReached());
        if (result.skippedInvalidJson() > 0) {
            System.out.printf("    - Skipped (malformed/empty JSON):  %,d%n", result.skippedInvalidJson());
        }
        System.out.println("--------------------------------------------------------------------------------");
        System.out.println("  BREAKDOWN BY CWE CATEGORY (Saved Files):");
        System.out.println("--------------------------------------------------------------------------------");
        System.out.printf("  %-16s | %-12s | %-12s | %-12s%n", "CWE Category", "Vulnerable", "Clean", "Total");
        System.out.println("  -----------------+--------------+--------------+-------------");

        List<CweStats> statsList = result.cweStatsList();
        int totalTableVuln = 0;
        int totalTableClean = 0;

        for (CweStats stat : statsList) {
            System.out.printf("  %-16s | %-12d | %-12d | %-12d%n",
                    stat.getCweId(),
                    stat.getVulnCount(),
                    stat.getCleanCount(),
                    stat.getTotalCount()
            );
            totalTableVuln += stat.getVulnCount();
            totalTableClean += stat.getCleanCount();
        }

        System.out.println("  -----------------+--------------+--------------+-------------");
        System.out.printf("  %-16s | %-12d | %-12d | %-12d%n",
                "TOTAL (" + statsList.size() + " CWEs)",
                totalTableVuln,
                totalTableClean,
                totalTableVuln + totalTableClean
        );
        System.out.println("--------------------------------------------------------------------------------");

        double totalSeconds = result.totalDurationMs() / 1000.0;
        long avgSpeed = (long) (result.totalLinesRead() / Math.max(0.001, totalSeconds));
        System.out.printf("  Execution Time:    %.2f seconds (%,d lines/sec)%n", totalSeconds, avgSpeed);
        System.out.printf("  Output Directory:  %s%n", result.outputDir().toAbsolutePath());
        Path manifestPath = result.outputDir().resolve("manifest.csv");
        if (Files.exists(manifestPath)) {
            System.out.printf("  Manifest Index:    %s%n", manifestPath.toAbsolutePath());
        }
        System.out.println("================================================================================");
    }
}

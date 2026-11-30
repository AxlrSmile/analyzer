package com.benchmark.diversevul.config;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Optional;

/**
 * Configuration parameters for DiverseVul dataset extraction.
 */
public class ExtractorConfig {

    private Path inputFile = Paths.get("diversevul_20230702.json");
    private Path outputDir = Paths.get("benchmark_100_dataset");

    private int targetVulnCount = 500;
    private int targetCleanCount = 500;

    private int minLines = 10;
    private int maxLines = 150;

    private int maxPerCwe = 0; // 0 = unlimited per category
    private boolean requireCwe = true; // require valid CWE for naming and classification
    private String fallbackCwe = "unknown";
    private boolean helpRequested = false;

    public ExtractorConfig() {
    }

    /**
     * Parses command line arguments.
     * Supports both flag options (--input, -i, etc.) and positional arguments: [input_file] [output_dir]
     */
    public static ExtractorConfig parse(String[] args) {
        ExtractorConfig config = new ExtractorConfig();

        int positionalIndex = 0;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i].trim();

            if ("--help".equalsIgnoreCase(arg) || "-h".equalsIgnoreCase(arg) || "/?".equals(arg)) {
                config.helpRequested = true;
                return config;
            } else if ("--input".equalsIgnoreCase(arg) || "-i".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.inputFile = Paths.get(args[++i]);
                }
            } else if ("--output".equalsIgnoreCase(arg) || "-o".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.outputDir = Paths.get(args[++i]);
                }
            } else if ("--vuln-count".equalsIgnoreCase(arg) || "-v".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.targetVulnCount = Integer.parseInt(args[++i]);
                }
            } else if ("--clean-count".equalsIgnoreCase(arg) || "-c".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.targetCleanCount = Integer.parseInt(args[++i]);
                }
            } else if ("--min-lines".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.minLines = Integer.parseInt(args[++i]);
                }
            } else if ("--max-lines".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.maxLines = Integer.parseInt(args[++i]);
                }
            } else if ("--max-per-cwe".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.maxPerCwe = Integer.parseInt(args[++i]);
                }
            } else if ("--require-cwe".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.requireCwe = Boolean.parseBoolean(args[++i]);
                }
            } else if ("--allow-empty-cwe".equalsIgnoreCase(arg)) {
                config.requireCwe = false;
            } else if ("--fallback-cwe".equalsIgnoreCase(arg)) {
                if (i + 1 < args.length) {
                    config.fallbackCwe = args[++i];
                }
            } else if (!arg.startsWith("-")) {
                // Positional arguments
                if (positionalIndex == 0) {
                    config.inputFile = Paths.get(arg);
                    positionalIndex++;
                } else if (positionalIndex == 1) {
                    config.outputDir = Paths.get(arg);
                    positionalIndex++;
                }
            }
        }

        // If default input file does not exist, try to locate any .json or .jsonl in the current directory
        if (!Files.exists(config.inputFile)) {
            findFirstJsonlFile().ifPresent(path -> config.inputFile = path);
        }

        return config;
    }

    private static Optional<Path> findFirstJsonlFile() {
        try {
            Path currentDir = Paths.get(".");
            return Files.list(currentDir)
                    .filter(p -> {
                        String name = p.getFileName().toString().toLowerCase();
                        return (name.endsWith(".json") || name.endsWith(".jsonl"))
                                && !name.equals("pom.xml")
                                && !Files.isDirectory(p);
                    })
                    .findFirst();
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    public static void printHelp() {
        System.out.println("DiverseVul Dataset Extractor Utility");
        System.out.println("=====================================");
        System.out.println("Extracts a balanced dataset of 1,000 C/C++ functions (500 vulnerable, 500 clean)");
        System.out.println("with line-count filtering and standardized naming for SAST benchmarks.\n");
        System.out.println("Usage:");
        System.out.println("  java -jar diversevul-extractor.jar [options]");
        System.out.println("  java -jar diversevul-extractor.jar <input_jsonl> <output_dir>\n");
        System.out.println("Options:");
        System.out.println("  -i, --input <file>         Input DiverseVul JSONL file (default: diversevul_20230702.json)");
        System.out.println("  -o, --output <dir>         Output directory (default: ./benchmark_100_dataset)");
        System.out.println("  -v, --vuln-count <N>       Target number of vulnerable samples (default: 500)");
        System.out.println("  -c, --clean-count <N>      Target number of clean samples (default: 500)");
        System.out.println("      --min-lines <N>        Minimum function line count (default: 10)");
        System.out.println("      --max-lines <N>        Maximum function line count (default: 150)");
        System.out.println("      --max-per-cwe <N>      Optional maximum samples per CWE category (0 = unlimited)");
        System.out.println("      --require-cwe <bool>   Require non-empty CWE tag (default: true)");
        System.out.println("      --allow-empty-cwe      Allow samples without CWE (assigns fallback label)");
        System.out.println("      --fallback-cwe <str>   Fallback CWE label if empty (default: unknown)");
        System.out.println("  -h, --help                 Display this help message\n");
    }

    public Path getInputFile() {
        return inputFile;
    }

    public Path getOutputDir() {
        return outputDir;
    }

    public int getTargetVulnCount() {
        return targetVulnCount;
    }

    public int getTargetCleanCount() {
        return targetCleanCount;
    }

    public int getTotalTargetCount() {
        return targetVulnCount + targetCleanCount;
    }

    public int getMinLines() {
        return minLines;
    }

    public int getMaxLines() {
        return maxLines;
    }

    public int getMaxPerCwe() {
        return maxPerCwe;
    }

    public boolean isRequireCwe() {
        return requireCwe;
    }

    public String getFallbackCwe() {
        return fallbackCwe;
    }

    public boolean isHelpRequested() {
        return helpRequested;
    }
}

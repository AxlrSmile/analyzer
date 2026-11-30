package com.benchmark.diversevul.model;

import java.util.List;

/**
 * Representation of a DiverseVul dataset item.
 */
public record DiverseVulRecord(
        String fileName,
        String func,
        int target,
        String normalizedCwe,
        List<String> rawCweList,
        int lineCount,
        String project,
        String commitId,
        String message
) {
    public boolean isVulnerable() {
        return target == 1;
    }

    public boolean isClean() {
        return target == 0;
    }
}

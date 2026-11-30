package com.benchmark.diversevul.model;

/**
 * Tracks statistics for a specific CWE category.
 */
public class CweStats implements Comparable<CweStats> {

    private final String cweId;
    private int vulnCount = 0;
    private int cleanCount = 0;

    public CweStats(String cweId) {
        this.cweId = cweId;
    }

    public synchronized void incrementVuln() {
        vulnCount++;
    }

    public synchronized void incrementClean() {
        cleanCount++;
    }

    public String getCweId() {
        return cweId;
    }

    public int getVulnCount() {
        return vulnCount;
    }

    public int getCleanCount() {
        return cleanCount;
    }

    public int getTotalCount() {
        return vulnCount + cleanCount;
    }

    @Override
    public int compareTo(CweStats o) {
        // Sort descending by total count, then alphabetically
        int cmp = Integer.compare(o.getTotalCount(), this.getTotalCount());
        if (cmp != 0) {
            return cmp;
        }
        return this.cweId.compareTo(o.cweId);
    }
}

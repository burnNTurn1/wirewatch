#pragma once

#include "packetparser.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVariantList>

#include <deque>
#include <vector>

struct AnomalyRecord {
    QString id;
    QString key;
    QString type; // port_scan, syn_flood, arp_spoof, traffic_spike, dns_anomaly, host_sweep, beaconing, suspicious_port, rst_storm, ai_finding
    QString severity; // high, medium, low
    QString title;
    QString detail;
    QString srcIp;
    QString dstIp;
    QString protocol;
    int dstPort = 0;
    qint64 firstSeenMs = 0;
    qint64 lastSeenMs = 0;
    int hitCount = 1;
    QStringList evidence;
    QString aiVerdict;        // benign, suspicious, malicious
    QString aiReason;
    QString aiRecommendation;
    bool aiDetected = false;
    bool dismissed = false;

    QVariantMap toVariantMap() const;
    QJsonObject toJson() const;
};

struct HostStats {
    QString ip;
    qint64 packets = 0;
    qint64 bytes = 0;
    QSet<quint16> ports;
    QSet<QString> protocols;
};

struct FlowStats {
    QString srcIp;
    QString dstIp;
    QString protocol;
    quint16 dstPort = 0;
    qint64 bytesOut = 0;
    qint64 bytesIn = 0;
    qint64 packetsOut = 0;
    qint64 packetsIn = 0;
    int synCount = 0;
    int rstCount = 0;
    qint64 firstSeenMs = 0;
    qint64 lastSeenMs = 0;
};

struct DnsDomainStats {
    QString domain;
    qint64 count = 0;
    qint64 firstSeenMs = 0;
    qint64 lastSeenMs = 0;
    int maxLabelLen = 0;
    double maxLabelEntropy = 0.0;
    QSet<QString> queriers;
};

struct TimelineBucket {
    qint64 minuteEpoch = 0; // timestampMs / 60000
    qint64 packets = 0;
    qint64 bytes = 0;
    int newConnections = 0;
    int dnsQueries = 0;
    int resets = 0;
    QSet<QString> uniqueHosts;
};

// Real-time packet telemetry recorder and deterministic anomaly detector.
// Captures directional flows, rare/unique DNS domains, and per-minute timeline
// buckets in bounded memory so a local LLM can discover subtle abnormalities
// beyond fixed deterministic rules.
class AnomalyEngine {
public:
    AnomalyEngine() = default;

    void reset(const QString &interfaceName = {}, qint64 startMs = 0);
    // Processes one parsed packet and returns true if an anomaly was created or updated.
    bool ingest(const PacketSummary &pkt);

    qint64 totalPackets() const { return m_totalPackets; }
    qint64 totalBytes() const { return m_totalBytes; }
    qint64 startMs() const { return m_startMs; }
    qint64 lastPacketMs() const { return m_lastPacketMs; }
    double currentBytesPerSec() const { return m_currentBytesPerSec; }
    double currentPacketsPerSec() const { return m_currentPacketsPerSec; }
    double peakBytesPerSec() const { return m_peakBytesPerSec; }
    double peakPacketsPerSec() const { return m_peakPacketsPerSec; }
    double baselineBytesPerSec() const { return m_baselineBytesPerSec; }

    int trackedFlowCount() const { return m_flows.size(); }
    int uniqueDomainCount() const { return m_dnsStats.size(); }
    int timelineBucketCount() const { return static_cast<int>(m_timeline.size()); }

    const QList<AnomalyRecord> &anomalies() const { return m_anomalies; }
    QList<AnomalyRecord> &anomalies() { return m_anomalies; }
    int activeAnomalyCount() const;
    int aiDiscoveredCount() const;
    int countBySeverity(const QString &severity) const;

    bool setDismissed(const QString &id, bool dismissed);
    bool applyAiReview(const QString &id, const QString &verdict, const QString &reason, const QString &recommendation);
    void clearAiDiscoveredAnomalies();
    QString addAiDiscoveredAnomaly(const QString &severity, const QString &verdict, const QString &title,
                                   const QString &reason, const QString &recommendation,
                                   const QString &srcIp, const QString &dstIp,
                                   const QString &protocol, int dstPort);

    QVariantList protocolBreakdown() const;
    QVariantList topTalkers(int limit = 10) const;
    QVariantList topDnsQueries(int limit = 10) const;

    // Builds a rich, structured JSON telemetry digest of the full recorded session
    // (flows, asymmetric uploads, unusual ports, rare DNS, timeline, and rule hints)
    // so the local Ollama model can independently discover abnormalities.
    QJsonObject buildSessionDigest(int plannedDurationSec = 0) const;

    static double shannonEntropy(const QString &text);

private:
    struct TimedPort {
        qint64 tsMs;
        quint16 port;
    };
    struct TimedIp {
        qint64 tsMs;
        QString ip;
    };
    struct RateBucket {
        qint64 second;
        qint64 packets = 0;
        qint64 bytes = 0;
    };

    bool recordAnomaly(const QString &key, const QString &type, const QString &severity, const QString &title,
                       const QString &detail, const QString &srcIp, const QString &dstIp, const QString &protocol,
                       int dstPort, qint64 timestampMs, const QString &evidenceLine);
    void recordFlow(const PacketSummary &pkt, const QString &proto, bool isSynOnly, bool isRst);
    void recordTimeline(const PacketSummary &pkt, const QString &proto, bool isSynOnly, bool isRst);
    void flushSecondBucket(const RateBucket &bucket);
    void pruneWindowsIfNeeded(qint64 nowMs);

    QString m_interfaceName;
    qint64 m_startMs = 0;
    qint64 m_lastPacketMs = 0;
    qint64 m_totalPackets = 0;
    qint64 m_totalBytes = 0;

    RateBucket m_activeBucket{0, 0, 0};
    std::deque<RateBucket> m_recentBuckets;
    double m_currentBytesPerSec = 0.0;
    double m_currentPacketsPerSec = 0.0;
    double m_peakBytesPerSec = 0.0;
    double m_peakPacketsPerSec = 0.0;
    double m_baselineBytesPerSec = 0.0;
    double m_baselinePacketsPerSec = 0.0;

    QHash<QString, qint64> m_protocolCounts;
    QHash<QString, HostStats> m_hosts;
    QHash<QString, FlowStats> m_flows;
    QHash<QString, DnsDomainStats> m_dnsStats;
    QHash<QString, qint64> m_icmpTypeCounts;
    std::deque<TimelineBucket> m_timeline;

    // Sliding-window detector state (pruned to stay bounded over multi-hour scans).
    QHash<QString, std::deque<TimedPort>> m_portScanWindow;
    QHash<QString, std::deque<qint64>> m_synWindow;
    QHash<QString, std::deque<qint64>> m_ackWindow;
    QHash<QString, std::deque<qint64>> m_dnsBurstWindow;
    QHash<QString, std::deque<TimedIp>> m_hostSweepWindow;
    QHash<QString, std::deque<qint64>> m_beaconWindow;
    std::deque<qint64> m_rstWindow;
    QHash<QString, QString> m_arpTable;
    QHash<QString, QSet<QString>> m_arpMacHistory;

    QList<AnomalyRecord> m_anomalies;
    QHash<QString, int> m_anomalyIndexByKey;
    int m_nextAnomalyNumber = 1;
    int m_nextAiNumber = 1;
    qint64 m_lastPruneMs = 0;
};

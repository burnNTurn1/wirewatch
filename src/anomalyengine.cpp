#include "anomalyengine.h"

#include <QDateTime>
#include <QJsonArray>

#include <algorithm>
#include <cmath>

namespace {

constexpr qint64 PortScanWindowMs = 60'000;
constexpr int PortScanThreshold = 15;

constexpr qint64 SynFloodWindowMs = 10'000;
constexpr int SynFloodThreshold = 50;

constexpr qint64 DnsBurstWindowMs = 10'000;
constexpr int DnsBurstThreshold = 40;

constexpr qint64 HostSweepWindowMs = 60'000;
constexpr int HostSweepThreshold = 15;

constexpr qint64 RstStormWindowMs = 10'000;
constexpr int RstStormThreshold = 30;

constexpr int BaselineWarmupSeconds = 15;
constexpr double SpikeBytesFloor = 2.0 * 1024.0 * 1024.0; // 2 MB/s
constexpr double SpikePacketsFloor = 1500.0;
constexpr double SpikeMultiplier = 4.0;

constexpr int MaxAnomalies = 500;
constexpr int MaxTrackedHosts = 2048;
constexpr int MaxTrackedFlows = 4096;
constexpr int MaxTrackedDomains = 4096;
constexpr int MaxWindowKeys = 2048;
constexpr size_t MaxTimelineMinutes = 240; // Up to 4 hours at 1-minute resolution

bool isSuspiciousPort(quint16 port, QString *serviceName) {
    switch (port) {
    case 23:
        *serviceName = QStringLiteral("Telnet");
        return true;
    case 445:
        *serviceName = QStringLiteral("SMB");
        return true;
    case 1337:
        *serviceName = QStringLiteral("Unusual (1337)");
        return true;
    case 3389:
        *serviceName = QStringLiteral("RDP");
        return true;
    case 4444:
        *serviceName = QStringLiteral("Metasploit / Shell (4444)");
        return true;
    case 5900:
        *serviceName = QStringLiteral("VNC");
        return true;
    case 6667:
        *serviceName = QStringLiteral("IRC");
        return true;
    case 9001:
    case 9050:
        *serviceName = QStringLiteral("Tor");
        return true;
    case 31337:
        *serviceName = QStringLiteral("Unusual (31337)");
        return true;
    default:
        return false;
    }
}

bool isCommonDesktopPort(quint16 port) {
    switch (port) {
    case 53:
    case 67:
    case 68:
    case 80:
    case 123:
    case 443:
    case 5353:
        return true;
    default:
        return false;
    }
}

bool isMulticastOrBroadcast(const QString &ip) {
    return ip.isEmpty()
        || ip == QStringLiteral("255.255.255.255")
        || ip.startsWith(QStringLiteral("224."))
        || ip.startsWith(QStringLiteral("239."))
        || ip.startsWith(QStringLiteral("ff0"));
}

QJsonObject flowToJson(const FlowStats &f) {
    const qint64 totalBytes = f.bytesOut + f.bytesIn;
    const double uploadRatio = totalBytes > 0
        ? static_cast<double>(f.bytesOut) / static_cast<double>(totalBytes) : 0.0;
    const qint64 durationSec = f.lastSeenMs >= f.firstSeenMs
        ? (f.lastSeenMs - f.firstSeenMs) / 1000 : 0;
    QJsonObject o;
    o.insert(QStringLiteral("src_ip"), f.srcIp);
    o.insert(QStringLiteral("dst_ip"), f.dstIp);
    o.insert(QStringLiteral("protocol"), f.protocol);
    o.insert(QStringLiteral("dst_port"), f.dstPort);
    o.insert(QStringLiteral("bytes_out"), f.bytesOut);
    o.insert(QStringLiteral("bytes_in"), f.bytesIn);
    o.insert(QStringLiteral("upload_ratio"), std::round(uploadRatio * 100.0) / 100.0);
    o.insert(QStringLiteral("packets"), f.packetsOut + f.packetsIn);
    o.insert(QStringLiteral("connections"), f.synCount);
    if (f.rstCount > 0)
        o.insert(QStringLiteral("resets"), f.rstCount);
    o.insert(QStringLiteral("duration_sec"), durationSec);
    return o;
}

} // namespace

QVariantMap AnomalyRecord::toVariantMap() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("type"), type},
        {QStringLiteral("severity"), severity},
        {QStringLiteral("title"), title},
        {QStringLiteral("detail"), detail},
        {QStringLiteral("srcIp"), srcIp},
        {QStringLiteral("dstIp"), dstIp},
        {QStringLiteral("protocol"), protocol},
        {QStringLiteral("dstPort"), dstPort},
        {QStringLiteral("firstSeenMs"), firstSeenMs},
        {QStringLiteral("lastSeenMs"), lastSeenMs},
        {QStringLiteral("hitCount"), hitCount},
        {QStringLiteral("evidence"), evidence},
        {QStringLiteral("aiVerdict"), aiVerdict},
        {QStringLiteral("aiReason"), aiReason},
        {QStringLiteral("aiRecommendation"), aiRecommendation},
        {QStringLiteral("aiDetected"), aiDetected},
        {QStringLiteral("dismissed"), dismissed},
    };
}

QJsonObject AnomalyRecord::toJson() const {
    QJsonObject obj;
    obj.insert(QStringLiteral("id"), id);
    obj.insert(QStringLiteral("type"), type);
    obj.insert(QStringLiteral("severity"), severity);
    obj.insert(QStringLiteral("title"), title);
    obj.insert(QStringLiteral("detail"), detail);
    obj.insert(QStringLiteral("src_ip"), srcIp);
    obj.insert(QStringLiteral("dst_ip"), dstIp);
    obj.insert(QStringLiteral("protocol"), protocol);
    obj.insert(QStringLiteral("dst_port"), dstPort);
    obj.insert(QStringLiteral("first_seen_ms"), firstSeenMs);
    obj.insert(QStringLiteral("last_seen_ms"), lastSeenMs);
    obj.insert(QStringLiteral("hit_count"), hitCount);
    obj.insert(QStringLiteral("ai_detected"), aiDetected);
    obj.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(evidence));
    if (!aiVerdict.isEmpty()) {
        obj.insert(QStringLiteral("ai_verdict"), aiVerdict);
        obj.insert(QStringLiteral("ai_reason"), aiReason);
        obj.insert(QStringLiteral("ai_recommendation"), aiRecommendation);
    }
    return obj;
}

double AnomalyEngine::shannonEntropy(const QString &text) {
    if (text.isEmpty())
        return 0.0;
    QHash<QChar, int> freq;
    for (const QChar c : text)
        ++freq[c];
    double entropy = 0.0;
    const double len = static_cast<double>(text.size());
    for (auto it = freq.constBegin(); it != freq.constEnd(); ++it) {
        const double p = static_cast<double>(it.value()) / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

void AnomalyEngine::reset(const QString &interfaceName, qint64 startMs) {
    m_interfaceName = interfaceName;
    m_startMs = startMs;
    m_lastPacketMs = startMs;
    m_totalPackets = 0;
    m_totalBytes = 0;
    m_activeBucket = RateBucket{0, 0, 0};
    m_recentBuckets.clear();
    m_currentBytesPerSec = 0.0;
    m_currentPacketsPerSec = 0.0;
    m_peakBytesPerSec = 0.0;
    m_peakPacketsPerSec = 0.0;
    m_baselineBytesPerSec = 0.0;
    m_baselinePacketsPerSec = 0.0;
    m_protocolCounts.clear();
    m_hosts.clear();
    m_flows.clear();
    m_dnsStats.clear();
    m_icmpTypeCounts.clear();
    m_timeline.clear();
    m_portScanWindow.clear();
    m_synWindow.clear();
    m_ackWindow.clear();
    m_dnsBurstWindow.clear();
    m_hostSweepWindow.clear();
    m_beaconWindow.clear();
    m_rstWindow.clear();
    m_arpTable.clear();
    m_arpMacHistory.clear();
    m_anomalies.clear();
    m_anomalyIndexByKey.clear();
    m_nextAnomalyNumber = 1;
    m_nextAiNumber = 1;
    m_lastPruneMs = startMs;
}

void AnomalyEngine::recordFlow(const PacketSummary &pkt, const QString &proto, bool isSynOnly, bool isRst) {
    if (pkt.srcIp.isEmpty() || pkt.dstIp.isEmpty() || isMulticastOrBroadcast(pkt.dstIp))
        return;
    if (proto != QStringLiteral("TCP") && proto != QStringLiteral("UDP") && proto != QStringLiteral("DNS"))
        return;

    // Pair bidirectional traffic under the service-side port (smaller port or SYN destination)
    // so bytes_out vs bytes_in accurately reflects upload/download asymmetry.
    QString clientIp = pkt.srcIp;
    QString serverIp = pkt.dstIp;
    quint16 servicePort = pkt.dstPort;
    bool outbound = true;

    const QString forwardKey = pkt.srcIp + QChar('>') + pkt.dstIp + QChar(':') + QString::number(pkt.dstPort) + QChar('/') + proto;
    const QString reverseKey = pkt.dstIp + QChar('>') + pkt.srcIp + QChar(':') + QString::number(pkt.srcPort) + QChar('/') + proto;

    QString key;
    if (m_flows.contains(forwardKey)) {
        key = forwardKey;
        outbound = true;
    } else if (m_flows.contains(reverseKey)) {
        key = reverseKey;
        outbound = false;
    } else {
        if (!isSynOnly && pkt.srcPort > 0 && pkt.srcPort < pkt.dstPort && pkt.dstPort >= 1024) {
            clientIp = pkt.dstIp;
            serverIp = pkt.srcIp;
            servicePort = pkt.srcPort;
            key = reverseKey;
            outbound = false;
        } else {
            key = forwardKey;
            outbound = true;
        }
        if (m_flows.size() >= MaxTrackedFlows)
            return;
        FlowStats fresh;
        fresh.srcIp = clientIp;
        fresh.dstIp = serverIp;
        fresh.protocol = proto;
        fresh.dstPort = servicePort;
        fresh.firstSeenMs = pkt.timestampMs;
        fresh.lastSeenMs = pkt.timestampMs;
        m_flows.insert(key, fresh);
    }

    FlowStats &flow = m_flows[key];
    flow.lastSeenMs = std::max(flow.lastSeenMs, pkt.timestampMs);
    if (outbound) {
        flow.bytesOut += pkt.wireLength;
        flow.packetsOut += 1;
    } else {
        flow.bytesIn += pkt.wireLength;
        flow.packetsIn += 1;
    }
    if (isSynOnly)
        flow.synCount += 1;
    if (isRst)
        flow.rstCount += 1;
}

void AnomalyEngine::recordTimeline(const PacketSummary &pkt, const QString &proto, bool isSynOnly, bool isRst) {
    const qint64 minute = pkt.timestampMs / 60000;
    if (m_timeline.empty() || m_timeline.back().minuteEpoch < minute) {
        TimelineBucket b;
        b.minuteEpoch = minute;
        m_timeline.push_back(b);
        if (m_timeline.size() > MaxTimelineMinutes)
            m_timeline.pop_front();
    }
    TimelineBucket &cur = m_timeline.back();
    cur.packets += 1;
    cur.bytes += pkt.wireLength;
    if (isSynOnly)
        cur.newConnections += 1;
    if (proto == QStringLiteral("DNS") && pkt.isDnsQuery)
        cur.dnsQueries += 1;
    if (isRst)
        cur.resets += 1;
    if (!pkt.srcIp.isEmpty() && cur.uniqueHosts.size() < 512)
        cur.uniqueHosts.insert(pkt.srcIp);
    if (!pkt.dstIp.isEmpty() && cur.uniqueHosts.size() < 512)
        cur.uniqueHosts.insert(pkt.dstIp);
}

bool AnomalyEngine::recordAnomaly(const QString &key, const QString &type, const QString &severity,
                                  const QString &title, const QString &detail, const QString &srcIp,
                                  const QString &dstIp, const QString &protocol, int dstPort,
                                  qint64 timestampMs, const QString &evidenceLine) {
    if (m_anomalyIndexByKey.contains(key)) {
        AnomalyRecord &existing = m_anomalies[m_anomalyIndexByKey.value(key)];
        existing.lastSeenMs = timestampMs;
        existing.hitCount += 1;
        existing.detail = detail;
        if (severity == QStringLiteral("high"))
            existing.severity = severity;
        if (!evidenceLine.isEmpty() && !existing.evidence.contains(evidenceLine)) {
            if (existing.evidence.size() >= 8)
                existing.evidence.removeFirst();
            existing.evidence.append(evidenceLine);
        }
        return true;
    }

    if (m_anomalies.size() >= MaxAnomalies)
        return false;

    AnomalyRecord rec;
    rec.id = QStringLiteral("A-%1").arg(m_nextAnomalyNumber++, 3, 10, QChar('0'));
    rec.key = key;
    rec.type = type;
    rec.severity = severity;
    rec.title = title;
    rec.detail = detail;
    rec.srcIp = srcIp;
    rec.dstIp = dstIp;
    rec.protocol = protocol;
    rec.dstPort = dstPort;
    rec.firstSeenMs = timestampMs;
    rec.lastSeenMs = timestampMs;
    rec.hitCount = 1;
    if (!evidenceLine.isEmpty())
        rec.evidence.append(evidenceLine);

    m_anomalyIndexByKey.insert(key, m_anomalies.size());
    m_anomalies.append(rec);
    return true;
}

void AnomalyEngine::flushSecondBucket(const RateBucket &bucket) {
    if (bucket.second <= 0)
        return;

    m_currentBytesPerSec = static_cast<double>(bucket.bytes);
    m_currentPacketsPerSec = static_cast<double>(bucket.packets);
    m_peakBytesPerSec = std::max(m_peakBytesPerSec, m_currentBytesPerSec);
    m_peakPacketsPerSec = std::max(m_peakPacketsPerSec, m_currentPacketsPerSec);

    if (static_cast<int>(m_recentBuckets.size()) >= BaselineWarmupSeconds) {
        double sumBytes = 0.0;
        double sumPackets = 0.0;
        for (const RateBucket &b : m_recentBuckets) {
            sumBytes += static_cast<double>(b.bytes);
            sumPackets += static_cast<double>(b.packets);
        }
        const double meanBytes = sumBytes / static_cast<double>(m_recentBuckets.size());
        const double meanPackets = sumPackets / static_cast<double>(m_recentBuckets.size());
        m_baselineBytesPerSec = meanBytes;
        m_baselinePacketsPerSec = meanPackets;

        const bool bytesSpike = m_currentBytesPerSec >= SpikeBytesFloor
            && m_currentBytesPerSec >= std::max(meanBytes, 1.0) * SpikeMultiplier;
        const bool packetsSpike = m_currentPacketsPerSec >= SpikePacketsFloor
            && m_currentPacketsPerSec >= std::max(meanPackets, 1.0) * SpikeMultiplier;

        if (bytesSpike || packetsSpike) {
            const double ratio = bytesSpike
                ? m_currentBytesPerSec / std::max(meanBytes, 1.0)
                : m_currentPacketsPerSec / std::max(meanPackets, 1.0);
            const QString severity = ratio >= 10.0 ? QStringLiteral("high") : QStringLiteral("medium");
            const QString detail = QStringLiteral("Observed %1 KB/s (%2 pkt/s) vs rolling baseline %3 KB/s (%4 pkt/s) — %5x surge.")
                .arg(m_currentBytesPerSec / 1024.0, 0, 'f', 1)
                .arg(static_cast<qint64>(m_currentPacketsPerSec))
                .arg(meanBytes / 1024.0, 0, 'f', 1)
                .arg(static_cast<qint64>(meanPackets))
                .arg(ratio, 0, 'f', 1);
            const QString evidence = QStringLiteral("t=%1s: %2 KB/s, %3 pkt/s")
                .arg(bucket.second)
                .arg(m_currentBytesPerSec / 1024.0, 0, 'f', 1)
                .arg(bucket.packets);
            recordAnomaly(QStringLiteral("traffic_spike"), QStringLiteral("traffic_spike"), severity,
                          QStringLiteral("Traffic rate spike"), detail, m_interfaceName, QString(),
                          QStringLiteral("ALL"), 0, bucket.second * 1000, evidence);
        }
    }

    m_recentBuckets.push_back(bucket);
    if (m_recentBuckets.size() > 180)
        m_recentBuckets.pop_front();
}

void AnomalyEngine::pruneWindowsIfNeeded(qint64 nowMs) {
    if (nowMs - m_lastPruneMs < 30'000)
        return;
    m_lastPruneMs = nowMs;

    auto prunePortMap = [&](QHash<QString, std::deque<TimedPort>> &map, qint64 windowMs) {
        for (auto it = map.begin(); it != map.end();) {
            auto &q = it.value();
            while (!q.empty() && nowMs - q.front().tsMs > windowMs)
                q.pop_front();
            if (q.empty())
                it = map.erase(it);
            else
                ++it;
        }
        if (map.size() > MaxWindowKeys)
            map.clear();
    };
    auto pruneTsMap = [&](QHash<QString, std::deque<qint64>> &map, qint64 windowMs) {
        for (auto it = map.begin(); it != map.end();) {
            auto &q = it.value();
            while (!q.empty() && nowMs - q.front() > windowMs)
                q.pop_front();
            if (q.empty())
                it = map.erase(it);
            else
                ++it;
        }
        if (map.size() > MaxWindowKeys)
            map.clear();
    };
    prunePortMap(m_portScanWindow, PortScanWindowMs);
    pruneTsMap(m_synWindow, SynFloodWindowMs);
    pruneTsMap(m_ackWindow, SynFloodWindowMs);
    pruneTsMap(m_dnsBurstWindow, DnsBurstWindowMs);
    pruneTsMap(m_beaconWindow, 3'600'000);

    for (auto it = m_hostSweepWindow.begin(); it != m_hostSweepWindow.end();) {
        auto &q = it.value();
        while (!q.empty() && nowMs - q.front().tsMs > HostSweepWindowMs)
            q.pop_front();
        if (q.empty())
            it = m_hostSweepWindow.erase(it);
        else
            ++it;
    }
    if (m_hostSweepWindow.size() > MaxWindowKeys)
        m_hostSweepWindow.clear();
}

bool AnomalyEngine::ingest(const PacketSummary &pkt) {
    const qint64 ts = pkt.timestampMs;
    if (m_startMs == 0)
        m_startMs = ts;
    m_lastPacketMs = std::max(m_lastPacketMs, ts);
    m_totalPackets += 1;
    m_totalBytes += pkt.wireLength;

    const QString proto = pkt.protocol.isEmpty() ? QStringLiteral("Other") : pkt.protocol;
    m_protocolCounts[proto] = m_protocolCounts.value(proto) + 1;

    const bool isTcp = (proto == QStringLiteral("TCP"));
    const bool isSynOnly = isTcp && ((pkt.tcpFlags & PacketSummary::TcpSyn) != 0)
        && ((pkt.tcpFlags & PacketSummary::TcpAck) == 0);
    const bool isAck = isTcp && ((pkt.tcpFlags & PacketSummary::TcpAck) != 0);
    const bool isRst = isTcp && ((pkt.tcpFlags & PacketSummary::TcpRst) != 0);

    // Track per-second throughput buckets for live stats and spike detection.
    const qint64 sec = ts / 1000;
    if (m_activeBucket.second == 0) {
        m_activeBucket.second = sec;
    } else if (sec > m_activeBucket.second) {
        flushSecondBucket(m_activeBucket);
        const qint64 gap = std::min<qint64>(sec - m_activeBucket.second - 1, 5);
        for (qint64 i = 1; i <= gap; ++i)
            flushSecondBucket(RateBucket{m_activeBucket.second + i, 0, 0});
        m_activeBucket = RateBucket{sec, 0, 0};
    }
    m_activeBucket.packets += 1;
    m_activeBucket.bytes += pkt.wireLength;
    m_currentBytesPerSec = std::max(m_currentBytesPerSec, static_cast<double>(m_activeBucket.bytes));
    m_currentPacketsPerSec = std::max(m_currentPacketsPerSec, static_cast<double>(m_activeBucket.packets));

    recordFlow(pkt, proto, isSynOnly, isRst);
    recordTimeline(pkt, proto, isSynOnly, isRst);

    if (proto == QStringLiteral("ICMP") || proto == QStringLiteral("ICMPv6")) {
        const QString icmpKey = QStringLiteral("%1 type=%2 code=%3").arg(proto).arg(pkt.icmpType).arg(pkt.icmpCode);
        m_icmpTypeCounts[icmpKey] = m_icmpTypeCounts.value(icmpKey) + 1;
    }

    auto recordHost = [&](const QString &ip, quint16 port) {
        if (ip.isEmpty() || isMulticastOrBroadcast(ip))
            return;
        if (!m_hosts.contains(ip) && m_hosts.size() >= MaxTrackedHosts)
            return;
        HostStats &h = m_hosts[ip];
        h.ip = ip;
        h.packets += 1;
        h.bytes += pkt.wireLength;
        if (port > 0 && h.ports.size() < 32)
            h.ports.insert(port);
        if (h.protocols.size() < 8)
            h.protocols.insert(proto);
    };
    recordHost(pkt.srcIp, pkt.dstPort);
    recordHost(pkt.dstIp, pkt.dstPort);

    bool triggered = false;

    // 1. ARP spoofing / MAC-IP conflict.
    if (proto == QStringLiteral("ARP") && !pkt.arpSenderIp.isEmpty() && !pkt.arpSenderMac.isEmpty()
        && pkt.arpSenderIp != QStringLiteral("0.0.0.0")) {
        if (m_arpMacHistory.size() < 512 || m_arpMacHistory.contains(pkt.arpSenderIp))
            m_arpMacHistory[pkt.arpSenderIp].insert(pkt.arpSenderMac);

        const auto it = m_arpTable.constFind(pkt.arpSenderIp);
        if (it != m_arpTable.constEnd() && it.value() != pkt.arpSenderMac) {
            const QString oldMac = it.value();
            const QString detail = QStringLiteral("IP %1 changed hardware address from %2 to %3 in ARP traffic.")
                .arg(pkt.arpSenderIp, oldMac, pkt.arpSenderMac);
            const QString evidence = QStringLiteral("ARP op=%1: %2 -> %3 (was %4)")
                .arg(pkt.arpOp).arg(pkt.arpSenderIp, pkt.arpSenderMac, oldMac);
            triggered |= recordAnomaly(QStringLiteral("arp_spoof:") + pkt.arpSenderIp,
                                       QStringLiteral("arp_spoof"), QStringLiteral("high"),
                                       QStringLiteral("ARP address conflict"), detail,
                                       pkt.arpSenderIp, pkt.dstIp, QStringLiteral("ARP"), 0, ts, evidence);
        }
        m_arpTable.insert(pkt.arpSenderIp, pkt.arpSenderMac);
    }

    // 2. Port scan detection (many distinct destination ports from one source in 60s).
    if (!pkt.srcIp.isEmpty() && pkt.dstPort > 0 && (isSynOnly || proto == QStringLiteral("UDP"))) {
        auto &win = m_portScanWindow[pkt.srcIp];
        win.push_back(TimedPort{ts, pkt.dstPort});
        while (!win.empty() && ts - win.front().tsMs > PortScanWindowMs)
            win.pop_front();
        QSet<quint16> distinctPorts;
        for (const TimedPort &tp : win)
            distinctPorts.insert(tp.port);
        if (distinctPorts.size() >= PortScanThreshold) {
            QList<quint16> sample = distinctPorts.values();
            std::sort(sample.begin(), sample.end());
            QStringList portList;
            for (int i = 0; i < std::min<int>(8, sample.size()); ++i)
                portList << QString::number(sample[i]);
            const QString detail = QStringLiteral("%1 probed %2 distinct destination ports in 60s (sample: %3).")
                .arg(pkt.srcIp).arg(distinctPorts.size()).arg(portList.join(QStringLiteral(", ")));
            const QString evidence = QStringLiteral("%1 -> %2:%3 (%4)")
                .arg(pkt.srcIp, pkt.dstIp).arg(pkt.dstPort).arg(proto);
            triggered |= recordAnomaly(QStringLiteral("port_scan:") + pkt.srcIp,
                                       QStringLiteral("port_scan"), QStringLiteral("high"),
                                       QStringLiteral("Port scan detected"), detail,
                                       pkt.srcIp, pkt.dstIp, proto, pkt.dstPort, ts, evidence);
        }
    }

    // 3. SYN flood / half-open connection burst.
    if (isSynOnly && !pkt.srcIp.isEmpty()) {
        auto &syns = m_synWindow[pkt.srcIp];
        syns.push_back(ts);
        while (!syns.empty() && ts - syns.front() > SynFloodWindowMs)
            syns.pop_front();
        auto &acks = m_ackWindow[pkt.srcIp];
        while (!acks.empty() && ts - acks.front() > SynFloodWindowMs)
            acks.pop_front();

        if (static_cast<int>(syns.size()) >= SynFloodThreshold && syns.size() > acks.size() * 3) {
            const QString detail = QStringLiteral("%1 sent %2 TCP SYN packets in 10s with only %3 ACKs.")
                .arg(pkt.srcIp).arg(syns.size()).arg(acks.size());
            const QString evidence = QStringLiteral("SYN burst %1 -> %2:%3")
                .arg(pkt.srcIp, pkt.dstIp).arg(pkt.dstPort);
            triggered |= recordAnomaly(QStringLiteral("syn_flood:") + pkt.srcIp,
                                       QStringLiteral("syn_flood"), QStringLiteral("high"),
                                       QStringLiteral("TCP SYN flood burst"), detail,
                                       pkt.srcIp, pkt.dstIp, QStringLiteral("TCP"), pkt.dstPort, ts, evidence);
        }
    } else if (isAck && !pkt.srcIp.isEmpty()) {
        auto &acks = m_ackWindow[pkt.srcIp];
        acks.push_back(ts);
        while (!acks.empty() && ts - acks.front() > SynFloodWindowMs)
            acks.pop_front();
    }

    // 4. DNS telemetry & anomalies (long/high-entropy domains and bursts).
    if (proto == QStringLiteral("DNS") && pkt.isDnsQuery && !pkt.dnsQuery.isEmpty()) {
        const QStringList labels = pkt.dnsQuery.split(QChar('.'), Qt::SkipEmptyParts);
        QString longestLabel;
        for (const QString &lbl : labels) {
            if (lbl.size() > longestLabel.size())
                longestLabel = lbl;
        }
        const double entropy = shannonEntropy(longestLabel);

        if (m_dnsStats.contains(pkt.dnsQuery) || m_dnsStats.size() < MaxTrackedDomains) {
            DnsDomainStats &ds = m_dnsStats[pkt.dnsQuery];
            if (ds.count == 0) {
                ds.domain = pkt.dnsQuery;
                ds.firstSeenMs = ts;
                ds.maxLabelLen = longestLabel.size();
                ds.maxLabelEntropy = entropy;
            }
            ds.count += 1;
            ds.lastSeenMs = ts;
            if (!pkt.srcIp.isEmpty() && ds.queriers.size() < 8)
                ds.queriers.insert(pkt.srcIp);
        }

        if (pkt.dnsQuery.size() > 75 || (longestLabel.size() >= 36 && entropy >= 3.6)) {
            const QString severity = (pkt.dnsQuery.size() > 110 || entropy >= 4.2)
                ? QStringLiteral("high") : QStringLiteral("medium");
            const QString detail = QStringLiteral("Suspicious DNS query (%1 chars, label entropy %2): %3")
                .arg(pkt.dnsQuery.size()).arg(entropy, 0, 'f', 2).arg(pkt.dnsQuery.left(96));
            const QString evidence = QStringLiteral("%1 queried %2").arg(pkt.srcIp, pkt.dnsQuery.left(120));
            const QString domainKey = labels.size() >= 2
                ? labels.mid(labels.size() - 2).join(QChar('.')) : pkt.dnsQuery;
            triggered |= recordAnomaly(QStringLiteral("dns_tunnel:") + domainKey,
                                       QStringLiteral("dns_anomaly"), severity,
                                       QStringLiteral("Suspicious DNS query"), detail,
                                       pkt.srcIp, pkt.dstIp, QStringLiteral("DNS"), 53, ts, evidence);
        }

        if (!pkt.srcIp.isEmpty()) {
            auto &qwin = m_dnsBurstWindow[pkt.srcIp];
            qwin.push_back(ts);
            while (!qwin.empty() && ts - qwin.front() > DnsBurstWindowMs)
                qwin.pop_front();
            if (static_cast<int>(qwin.size()) >= DnsBurstThreshold) {
                const QString detail = QStringLiteral("%1 issued %2 DNS queries within 10s (latest: %3).")
                    .arg(pkt.srcIp).arg(qwin.size()).arg(pkt.dnsQuery.left(64));
                const QString evidence = QStringLiteral("DNS query: %1").arg(pkt.dnsQuery.left(96));
                triggered |= recordAnomaly(QStringLiteral("dns_burst:") + pkt.srcIp,
                                           QStringLiteral("dns_anomaly"), QStringLiteral("medium"),
                                           QStringLiteral("DNS query burst"), detail,
                                           pkt.srcIp, pkt.dstIp, QStringLiteral("DNS"), 53, ts, evidence);
            }
        }
    }

    // 5. Host sweep (one source contacting many distinct IPs on the same port or ICMP echo).
    const bool isIcmpEcho = (proto == QStringLiteral("ICMP") && pkt.icmpType == 8)
        || (proto == QStringLiteral("ICMPv6") && pkt.icmpType == 128);
    if (!pkt.srcIp.isEmpty() && !pkt.dstIp.isEmpty() && !isMulticastOrBroadcast(pkt.dstIp)
        && (isSynOnly || isIcmpEcho)) {
        const QString sweepKey = pkt.srcIp + QChar(':') + (isIcmpEcho ? QStringLiteral("icmp") : QString::number(pkt.dstPort));
        auto &win = m_hostSweepWindow[sweepKey];
        win.push_back(TimedIp{ts, pkt.dstIp});
        while (!win.empty() && ts - win.front().tsMs > HostSweepWindowMs)
            win.pop_front();
        QSet<QString> distinctIps;
        for (const TimedIp &ti : win)
            distinctIps.insert(ti.ip);
        if (distinctIps.size() >= HostSweepThreshold) {
            const QString targetDesc = isIcmpEcho ? QStringLiteral("ICMP echo")
                : QStringLiteral("port %1").arg(pkt.dstPort);
            const QString detail = QStringLiteral("%1 swept %2 distinct hosts over %3 in 60s.")
                .arg(pkt.srcIp).arg(distinctIps.size()).arg(targetDesc);
            const QString evidence = QStringLiteral("%1 -> %2 (%3)").arg(pkt.srcIp, pkt.dstIp, targetDesc);
            triggered |= recordAnomaly(QStringLiteral("host_sweep:") + sweepKey,
                                       QStringLiteral("host_sweep"), QStringLiteral("medium"),
                                       QStringLiteral("Network host sweep"), detail,
                                       pkt.srcIp, pkt.dstIp, proto, pkt.dstPort, ts, evidence);
        }
    }

    // 6. Periodic beaconing (regular connection intervals with low jitter).
    if (isSynOnly && !pkt.dstIp.isEmpty() && pkt.dstPort > 0 && !isMulticastOrBroadcast(pkt.dstIp)) {
        const QString bKey = pkt.srcIp + QStringLiteral("->") + pkt.dstIp + QChar(':') + QString::number(pkt.dstPort);
        auto &times = m_beaconWindow[bKey];
        if (times.empty() || ts - times.back() >= 4000) {
            times.push_back(ts);
            if (times.size() > 10)
                times.pop_front();
            if (times.size() >= 6) {
                std::vector<double> deltas;
                deltas.reserve(times.size() - 1);
                double sum = 0.0;
                for (size_t i = 1; i < times.size(); ++i) {
                    const double d = static_cast<double>(times[i] - times[i - 1]) / 1000.0;
                    deltas.push_back(d);
                    sum += d;
                }
                const double mean = sum / static_cast<double>(deltas.size());
                if (mean >= 5.0 && mean <= 600.0) {
                    double var = 0.0;
                    for (double d : deltas)
                        var += (d - mean) * (d - mean);
                    const double stddev = std::sqrt(var / static_cast<double>(deltas.size()));
                    const double cv = stddev / mean;
                    if (cv < 0.12) {
                        const QString detail = QStringLiteral("Periodic connections from %1 to %2:%3 every %4s (jitter %5%).")
                            .arg(pkt.srcIp, pkt.dstIp).arg(pkt.dstPort)
                            .arg(mean, 0, 'f', 1).arg(cv * 100.0, 0, 'f', 1);
                        const QString evidence = QStringLiteral("%1 intervals, avg %2s").arg(deltas.size()).arg(mean, 0, 'f', 1);
                        triggered |= recordAnomaly(QStringLiteral("beacon:") + bKey,
                                                   QStringLiteral("beaconing"), QStringLiteral("medium"),
                                                   QStringLiteral("Periodic beaconing pattern"), detail,
                                                   pkt.srcIp, pkt.dstIp, QStringLiteral("TCP"), pkt.dstPort, ts, evidence);
                    }
                }
            }
        }
    }

    // 7. High-risk / unusual port activity.
    if ((isSynOnly || proto == QStringLiteral("UDP")) && !pkt.srcIp.isEmpty() && !pkt.dstIp.isEmpty()) {
        QString svc;
        quint16 flaggedPort = 0;
        if (isSuspiciousPort(pkt.dstPort, &svc))
            flaggedPort = pkt.dstPort;
        else if (isSuspiciousPort(pkt.srcPort, &svc))
            flaggedPort = pkt.srcPort;
        if (flaggedPort > 0) {
            const QString detail = QStringLiteral("%1 traffic involving high-risk port %2 (%3) between %4 and %5.")
                .arg(proto).arg(flaggedPort).arg(svc, pkt.srcIp, pkt.dstIp);
            const QString evidence = QStringLiteral("%1:%2 -> %3:%4")
                .arg(pkt.srcIp).arg(pkt.srcPort).arg(pkt.dstIp).arg(pkt.dstPort);
            triggered |= recordAnomaly(QStringLiteral("sus_port:%1:%2:%3").arg(pkt.srcIp, pkt.dstIp).arg(flaggedPort),
                                       QStringLiteral("suspicious_port"), QStringLiteral("medium"),
                                       QStringLiteral("High-risk port traffic (%1)").arg(svc), detail,
                                       pkt.srcIp, pkt.dstIp, proto, flaggedPort, ts, evidence);
        }
    }

    // 8. TCP RST / ICMP Unreachable storm.
    const bool isUnreach = (proto == QStringLiteral("ICMP") && pkt.icmpType == 3)
        || (proto == QStringLiteral("ICMPv6") && pkt.icmpType == 1);
    if (isRst || isUnreach) {
        m_rstWindow.push_back(ts);
        while (!m_rstWindow.empty() && ts - m_rstWindow.front() > RstStormWindowMs)
            m_rstWindow.pop_front();
        if (static_cast<int>(m_rstWindow.size()) >= RstStormThreshold) {
            const QString detail = QStringLiteral("Observed %1 TCP resets or ICMP unreachable errors within 10s.")
                .arg(m_rstWindow.size());
            const QString evidence = QStringLiteral("%1 -> %2 (%3)")
                .arg(pkt.srcIp, pkt.dstIp, isRst ? QStringLiteral("TCP RST") : QStringLiteral("ICMP Unreachable"));
            triggered |= recordAnomaly(QStringLiteral("rst_storm"), QStringLiteral("rst_storm"),
                                       QStringLiteral("low"), QStringLiteral("Connection reset storm"),
                                       detail, pkt.srcIp, pkt.dstIp, proto, pkt.dstPort, ts, evidence);
        }
    }

    pruneWindowsIfNeeded(ts);
    return triggered;
}

int AnomalyEngine::activeAnomalyCount() const {
    int count = 0;
    for (const AnomalyRecord &rec : m_anomalies) {
        if (!rec.dismissed)
            ++count;
    }
    return count;
}

int AnomalyEngine::aiDiscoveredCount() const {
    int count = 0;
    for (const AnomalyRecord &rec : m_anomalies) {
        if (!rec.dismissed && rec.aiDetected)
            ++count;
    }
    return count;
}

int AnomalyEngine::countBySeverity(const QString &severity) const {
    int count = 0;
    for (const AnomalyRecord &rec : m_anomalies) {
        if (!rec.dismissed && rec.severity == severity)
            ++count;
    }
    return count;
}

bool AnomalyEngine::setDismissed(const QString &id, bool dismissed) {
    for (AnomalyRecord &rec : m_anomalies) {
        if (rec.id == id) {
            if (rec.dismissed == dismissed)
                return false;
            rec.dismissed = dismissed;
            return true;
        }
    }
    return false;
}

bool AnomalyEngine::applyAiReview(const QString &id, const QString &verdict, const QString &reason,
                                  const QString &recommendation) {
    for (AnomalyRecord &rec : m_anomalies) {
        if (rec.id == id) {
            rec.aiVerdict = verdict;
            rec.aiReason = reason;
            rec.aiRecommendation = recommendation;
            return true;
        }
    }
    return false;
}

void AnomalyEngine::clearAiDiscoveredAnomalies() {
    QList<AnomalyRecord> kept;
    m_anomalyIndexByKey.clear();
    for (const AnomalyRecord &rec : m_anomalies) {
        if (rec.aiDetected)
            continue;
        m_anomalyIndexByKey.insert(rec.key, kept.size());
        kept.append(rec);
    }
    m_anomalies = kept;
    m_nextAiNumber = 1;
}

QString AnomalyEngine::addAiDiscoveredAnomaly(const QString &severity, const QString &verdict,
                                              const QString &title, const QString &reason,
                                              const QString &recommendation, const QString &srcIp,
                                              const QString &dstIp, const QString &protocol, int dstPort) {
    if (m_anomalies.size() >= MaxAnomalies || title.trimmed().isEmpty())
        return {};

    AnomalyRecord rec;
    rec.id = QStringLiteral("AI-%1").arg(m_nextAiNumber++, 3, 10, QChar('0'));
    rec.key = QStringLiteral("ai:") + rec.id;
    rec.type = QStringLiteral("ai_finding");
    rec.severity = severity;
    rec.title = title.trimmed();
    rec.detail = reason.trimmed();
    rec.srcIp = srcIp.trimmed();
    rec.dstIp = dstIp.trimmed();
    rec.protocol = protocol.trimmed();
    rec.dstPort = dstPort;
    rec.firstSeenMs = m_startMs > 0 ? m_startMs : m_lastPacketMs;
    rec.lastSeenMs = m_lastPacketMs;
    rec.hitCount = 1;
    rec.aiVerdict = verdict.isEmpty() ? QStringLiteral("suspicious") : verdict;
    rec.aiReason = reason.trimmed();
    rec.aiRecommendation = recommendation.trimmed();
    rec.aiDetected = true;

    m_anomalyIndexByKey.insert(rec.key, m_anomalies.size());
    m_anomalies.append(rec);
    return rec.id;
}

QVariantList AnomalyEngine::protocolBreakdown() const {
    static const QStringList order = {
        QStringLiteral("TCP"), QStringLiteral("UDP"), QStringLiteral("DNS"),
        QStringLiteral("ICMP"), QStringLiteral("ICMPv6"), QStringLiteral("ARP"), QStringLiteral("Other")
    };
    QVariantList result;
    for (const QString &name : order) {
        const qint64 count = m_protocolCounts.value(name, 0);
        if (count == 0)
            continue;
        const double share = m_totalPackets > 0 ? static_cast<double>(count) / static_cast<double>(m_totalPackets) : 0.0;
        result.append(QVariantMap{
            {QStringLiteral("name"), name},
            {QStringLiteral("packets"), count},
            {QStringLiteral("share"), share},
        });
    }
    return result;
}

QVariantList AnomalyEngine::topTalkers(int limit) const {
    QList<HostStats> list = m_hosts.values();
    std::sort(list.begin(), list.end(), [](const HostStats &a, const HostStats &b) {
        return a.bytes > b.bytes;
    });
    QVariantList out;
    const int n = std::min<int>(limit, list.size());
    for (int i = 0; i < n; ++i) {
        const HostStats &h = list[i];
        QList<quint16> ports = h.ports.values();
        std::sort(ports.begin(), ports.end());
        QStringList portStrings;
        for (int p = 0; p < std::min<int>(6, ports.size()); ++p)
            portStrings << QString::number(ports[p]);
        QStringList protos = h.protocols.values();
        protos.sort();
        out.append(QVariantMap{
            {QStringLiteral("ip"), h.ip},
            {QStringLiteral("packets"), h.packets},
            {QStringLiteral("bytes"), h.bytes},
            {QStringLiteral("ports"), portStrings.join(QStringLiteral(", "))},
            {QStringLiteral("protocols"), protos.join(QStringLiteral(", "))},
        });
    }
    return out;
}

QVariantList AnomalyEngine::topDnsQueries(int limit) const {
    QList<DnsDomainStats> list = m_dnsStats.values();
    std::sort(list.begin(), list.end(), [](const DnsDomainStats &a, const DnsDomainStats &b) {
        if (a.count != b.count)
            return a.count > b.count;
        return a.domain < b.domain;
    });
    QVariantList out;
    const int n = std::min<int>(limit, list.size());
    for (int i = 0; i < n; ++i) {
        out.append(QVariantMap{
            {QStringLiteral("domain"), list[i].domain},
            {QStringLiteral("count"), list[i].count},
        });
    }
    return out;
}

QJsonObject AnomalyEngine::buildSessionDigest(int plannedDurationSec) const {
    QJsonObject digest;
    digest.insert(QStringLiteral("interface"), m_interfaceName);
    const qint64 durationSec = m_startMs > 0 && m_lastPacketMs >= m_startMs
        ? std::max<qint64>(1, (m_lastPacketMs - m_startMs) / 1000) : 0;
    digest.insert(QStringLiteral("observed_duration_seconds"), durationSec);
    digest.insert(QStringLiteral("planned_duration_seconds"), plannedDurationSec);
    digest.insert(QStringLiteral("total_packets"), m_totalPackets);
    digest.insert(QStringLiteral("total_bytes"), m_totalBytes);
    digest.insert(QStringLiteral("peak_bytes_per_sec"), m_peakBytesPerSec);
    digest.insert(QStringLiteral("peak_packets_per_sec"), m_peakPacketsPerSec);
    digest.insert(QStringLiteral("baseline_bytes_per_sec"), m_baselineBytesPerSec);
    digest.insert(QStringLiteral("unique_flows_tracked"), m_flows.size());
    digest.insert(QStringLiteral("unique_dns_domains"), m_dnsStats.size());

    QJsonObject protos;
    for (auto it = m_protocolCounts.constBegin(); it != m_protocolCounts.constEnd(); ++it)
        protos.insert(it.key(), it.value());
    digest.insert(QStringLiteral("protocols"), protos);

    // 1. Top hosts summary.
    QJsonArray talkers;
    for (const QVariant &v : topTalkers(15)) {
        const QVariantMap m = v.toMap();
        talkers.append(QJsonObject{
            {QStringLiteral("ip"), m.value(QStringLiteral("ip")).toString()},
            {QStringLiteral("packets"), m.value(QStringLiteral("packets")).toLongLong()},
            {QStringLiteral("bytes"), m.value(QStringLiteral("bytes")).toLongLong()},
            {QStringLiteral("ports"), m.value(QStringLiteral("ports")).toString()},
            {QStringLiteral("protocols"), m.value(QStringLiteral("protocols")).toString()},
        });
    }
    digest.insert(QStringLiteral("top_hosts"), talkers);

    // 2. Directional flow tables so the LLM can independently spot slow exfiltration,
    // unusual outbound ports, slow probes, and unexpected conversations.
    QList<FlowStats> allFlows = m_flows.values();
    std::sort(allFlows.begin(), allFlows.end(), [](const FlowStats &a, const FlowStats &b) {
        return (a.bytesOut + a.bytesIn) > (b.bytesOut + b.bytesIn);
    });
    QJsonArray topFlows;
    for (int i = 0; i < std::min<int>(20, allFlows.size()); ++i)
        topFlows.append(flowToJson(allFlows[i]));
    digest.insert(QStringLiteral("top_flows"), topFlows);

    // Flows with heavy outbound upload asymmetry (> 64 KB uploaded and > 2.5x download).
    QList<FlowStats> uploadFlows;
    for (const FlowStats &f : allFlows) {
        if (f.bytesOut >= 65536 && static_cast<double>(f.bytesOut) >= std::max<double>(f.bytesIn, 1.0) * 2.5)
            uploadFlows.append(f);
    }
    std::sort(uploadFlows.begin(), uploadFlows.end(), [](const FlowStats &a, const FlowStats &b) {
        return a.bytesOut > b.bytesOut;
    });
    QJsonArray asymFlows;
    for (int i = 0; i < std::min<int>(10, uploadFlows.size()); ++i)
        asymFlows.append(flowToJson(uploadFlows[i]));
    digest.insert(QStringLiteral("asymmetric_upload_flows"), asymFlows);

    // Flows on non-standard ports (outside HTTP/HTTPS/DNS/NTP/mDNS/DHCP).
    QList<FlowStats> oddFlows;
    for (const FlowStats &f : allFlows) {
        if (f.dstPort > 0 && !isCommonDesktopPort(f.dstPort))
            oddFlows.append(f);
    }
    std::sort(oddFlows.begin(), oddFlows.end(), [](const FlowStats &a, const FlowStats &b) {
        if (a.synCount != b.synCount)
            return a.synCount > b.synCount;
        return (a.bytesOut + a.bytesIn) > (b.bytesOut + b.bytesIn);
    });
    QJsonArray unusualPortFlows;
    for (int i = 0; i < std::min<int>(15, oddFlows.size()); ++i)
        unusualPortFlows.append(flowToJson(oddFlows[i]));
    digest.insert(QStringLiteral("unusual_port_flows"), unusualPortFlows);

    // 3. Frequent DNS queries + rare/novel DNS domains (never buried by top-20 noise).
    QList<DnsDomainStats> dnsList = m_dnsStats.values();
    std::sort(dnsList.begin(), dnsList.end(), [](const DnsDomainStats &a, const DnsDomainStats &b) {
        if (a.count != b.count)
            return a.count > b.count;
        return a.domain < b.domain;
    });
    QJsonArray topDns;
    QSet<QString> topDnsNames;
    for (int i = 0; i < std::min<int>(20, dnsList.size()); ++i) {
        topDnsNames.insert(dnsList[i].domain);
        topDns.append(QJsonObject{
            {QStringLiteral("domain"), dnsList[i].domain},
            {QStringLiteral("count"), dnsList[i].count},
        });
    }
    digest.insert(QStringLiteral("top_dns_queries"), topDns);

    // Prioritize rare (count <= 3), high-entropy, or longer unique domains for LLM review.
    QList<DnsDomainStats> notableDns;
    for (const DnsDomainStats &ds : dnsList) {
        if (ds.count <= 3 || ds.maxLabelEntropy >= 3.2 || ds.domain.size() >= 32 || !topDnsNames.contains(ds.domain))
            notableDns.append(ds);
    }
    std::sort(notableDns.begin(), notableDns.end(), [](const DnsDomainStats &a, const DnsDomainStats &b) {
        const double scoreA = a.maxLabelEntropy * 2.0 + (a.count <= 2 ? 2.0 : 0.0) + (a.domain.size() > 35 ? 2.0 : 0.0);
        const double scoreB = b.maxLabelEntropy * 2.0 + (b.count <= 2 ? 2.0 : 0.0) + (b.domain.size() > 35 ? 2.0 : 0.0);
        if (std::abs(scoreA - scoreB) > 0.01)
            return scoreA > scoreB;
        return a.domain < b.domain;
    });
    QJsonArray rareDns;
    for (int i = 0; i < std::min<int>(35, notableDns.size()); ++i) {
        const DnsDomainStats &ds = notableDns[i];
        rareDns.append(QJsonObject{
            {QStringLiteral("domain"), ds.domain},
            {QStringLiteral("count"), ds.count},
            {QStringLiteral("label_entropy"), std::round(ds.maxLabelEntropy * 100.0) / 100.0},
            {QStringLiteral("queriers"), QJsonArray::fromStringList(ds.queriers.values())},
        });
    }
    digest.insert(QStringLiteral("rare_or_notable_dns"), rareDns);

    // 4. Activity timeline (1-minute buckets for short captures, grouped into 5-minute buckets for > 30m).
    QJsonArray timeline;
    const int groupSize = m_timeline.size() > 30 ? 5 : 1;
    for (size_t i = 0; i < m_timeline.size(); i += static_cast<size_t>(groupSize)) {
        qint64 packets = 0, bytes = 0;
        int conns = 0, dns = 0, rsts = 0;
        QSet<QString> hosts;
        const qint64 startMin = m_timeline[i].minuteEpoch;
        for (size_t j = i; j < std::min(m_timeline.size(), i + static_cast<size_t>(groupSize)); ++j) {
            packets += m_timeline[j].packets;
            bytes += m_timeline[j].bytes;
            conns += m_timeline[j].newConnections;
            dns += m_timeline[j].dnsQueries;
            rsts += m_timeline[j].resets;
            for (const QString &h : m_timeline[j].uniqueHosts)
                hosts.insert(h);
        }
        const QString timeLabel = QDateTime::fromMSecsSinceEpoch(startMin * 60000).toString(QStringLiteral("HH:mm"));
        timeline.append(QJsonObject{
            {QStringLiteral("time"), timeLabel},
            {QStringLiteral("window_minutes"), groupSize},
            {QStringLiteral("packets"), packets},
            {QStringLiteral("bytes"), bytes},
            {QStringLiteral("new_connections"), conns},
            {QStringLiteral("dns_queries"), dns},
            {QStringLiteral("resets"), rsts},
            {QStringLiteral("unique_hosts"), hosts.size()},
        });
    }
    digest.insert(QStringLiteral("timeline"), timeline);

    // 5. ARP and ICMP summaries.
    QJsonArray multiMacArp;
    for (auto it = m_arpMacHistory.constBegin(); it != m_arpMacHistory.constEnd(); ++it) {
        if (it.value().size() > 1) {
            multiMacArp.append(QJsonObject{
                {QStringLiteral("ip"), it.key()},
                {QStringLiteral("macs"), QJsonArray::fromStringList(it.value().values())},
            });
        }
    }
    digest.insert(QStringLiteral("arp_summary"), QJsonObject{
        {QStringLiteral("observed_ips"), m_arpMacHistory.size()},
        {QStringLiteral("ip_mac_conflicts"), multiMacArp},
    });

    QJsonObject icmpSummary;
    for (auto it = m_icmpTypeCounts.constBegin(); it != m_icmpTypeCounts.constEnd(); ++it)
        icmpSummary.insert(it.key(), it.value());
    digest.insert(QStringLiteral("icmp_summary"), icmpSummary);

    // 6. Deterministic heuristic hints (capped to top 20 highest-severity items for fast LLM evaluation).
    QList<const AnomalyRecord *> ruleHints;
    for (const AnomalyRecord &rec : m_anomalies) {
        if (!rec.dismissed && !rec.aiDetected)
            ruleHints.append(&rec);
    }
    std::sort(ruleHints.begin(), ruleHints.end(), [](const AnomalyRecord *a, const AnomalyRecord *b) {
        auto rank = [](const QString &s) { return s == QStringLiteral("high") ? 0 : (s == QStringLiteral("medium") ? 1 : 2); };
        if (rank(a->severity) != rank(b->severity))
            return rank(a->severity) < rank(b->severity);
        return a->hitCount > b->hitCount;
    });
    QJsonArray anomalies;
    for (int i = 0; i < std::min<int>(20, ruleHints.size()); ++i) {
        QJsonObject obj = ruleHints[i]->toJson();
        if (ruleHints[i]->evidence.size() > 3)
            obj.insert(QStringLiteral("evidence"), QJsonArray::fromStringList(ruleHints[i]->evidence.mid(0, 3)));
        anomalies.append(obj);
    }
    digest.insert(QStringLiteral("flagged_anomalies"), anomalies);
    return digest;
}

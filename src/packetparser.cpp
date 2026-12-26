#include "packetparser.h"

#include <QHostAddress>

#include <cstring>

namespace {

constexpr int DltNull = 0;
constexpr int DltEn10Mb = 1;
constexpr int DltRaw = 12;
constexpr int DltRawAlt = 101;
constexpr int DltLinuxSll = 113;
constexpr int DltLinuxSll2 = 276;

quint16 readBe16(const uint8_t *p) {
    return static_cast<quint16>((static_cast<quint16>(p[0]) << 8) | p[1]);
}

quint32 readBe32(const uint8_t *p) {
    return (static_cast<quint32>(p[0]) << 24)
         | (static_cast<quint32>(p[1]) << 16)
         | (static_cast<quint32>(p[2]) << 8)
         | static_cast<quint32>(p[3]);
}

QString formatMac(const uint8_t *p) {
    return QStringLiteral("%1:%2:%3:%4:%5:%6")
        .arg(p[0], 2, 16, QChar('0'))
        .arg(p[1], 2, 16, QChar('0'))
        .arg(p[2], 2, 16, QChar('0'))
        .arg(p[3], 2, 16, QChar('0'))
        .arg(p[4], 2, 16, QChar('0'))
        .arg(p[5], 2, 16, QChar('0'));
}

QString formatIpv4(const uint8_t *p) {
    return QHostAddress(readBe32(p)).toString();
}

QString formatIpv6(const uint8_t *p) {
    Q_IPV6ADDR addr;
    std::memcpy(addr.c, p, 16);
    return QHostAddress(addr).toString();
}

// Decodes the first DNS question name while guarding against malformed pointer loops.
QString parseDnsQname(const uint8_t *dns, uint32_t len) {
    if (len < 13)
        return {};
    QStringList labels;
    uint32_t offset = 12;
    int jumps = 0;
    int totalChars = 0;

    while (offset < len) {
        const uint8_t tag = dns[offset];
        if (tag == 0)
            break;
        if ((tag & 0xC0) == 0xC0) {
            if (offset + 1 >= len || ++jumps > 16)
                break;
            const uint32_t ptr = static_cast<uint32_t>(((tag & 0x3F) << 8) | dns[offset + 1]);
            if (ptr >= len)
                break;
            offset = ptr;
            continue;
        }
        if ((tag & 0xC0) != 0)
            break;
        ++offset;
        if (offset + tag > len)
            break;
        QString label;
        label.reserve(tag);
        for (uint8_t i = 0; i < tag; ++i) {
            const uint8_t ch = dns[offset + i];
            label.append((ch >= 33 && ch <= 126) ? QChar(ch) : QChar('?'));
        }
        labels.append(label);
        totalChars += tag + 1;
        if (totalChars > 255)
            break;
        offset += tag;
    }
    return labels.join(QChar('.')).toLower();
}

void parseTransport(quint8 proto, const uint8_t *payload, uint32_t len, bool ipv6, PacketSummary *out) {
    if (proto == 6) {
        out->protocol = QStringLiteral("TCP");
        if (len >= 14) {
            out->srcPort = readBe16(payload);
            out->dstPort = readBe16(payload + 2);
            out->tcpFlags = payload[13];
        }
    } else if (proto == 17) {
        out->protocol = QStringLiteral("UDP");
        if (len >= 8) {
            out->srcPort = readBe16(payload);
            out->dstPort = readBe16(payload + 2);
            if ((out->srcPort == 53 || out->dstPort == 53) && len >= 20) {
                const uint8_t *dns = payload + 8;
                const uint32_t dnsLen = len - 8;
                const quint16 flags = readBe16(dns + 2);
                const quint16 qdCount = readBe16(dns + 4);
                out->protocol = QStringLiteral("DNS");
                out->isDnsQuery = (flags & 0x8000) == 0;
                if (qdCount > 0)
                    out->dnsQuery = parseDnsQname(dns, dnsLen);
            }
        }
    } else if (proto == 1 && !ipv6) {
        out->protocol = QStringLiteral("ICMP");
        if (len >= 2) {
            out->icmpType = payload[0];
            out->icmpCode = payload[1];
        }
    } else if (proto == 58 && ipv6) {
        out->protocol = QStringLiteral("ICMPv6");
        if (len >= 2) {
            out->icmpType = payload[0];
            out->icmpCode = payload[1];
        }
    } else {
        out->protocol = QStringLiteral("Other");
    }
}

void parseIpv4(const uint8_t *ip, uint32_t len, PacketSummary *out) {
    if (len < 20 || (ip[0] >> 4) != 4)
        return;
    const uint32_t ihl = static_cast<uint32_t>(ip[0] & 0x0F) * 4;
    if (ihl < 20 || ihl > len)
        return;
    out->srcIp = formatIpv4(ip + 12);
    out->dstIp = formatIpv4(ip + 16);
    parseTransport(ip[9], ip + ihl, len - ihl, false, out);
}

void parseIpv6(const uint8_t *ip, uint32_t len, PacketSummary *out) {
    if (len < 40 || (ip[0] >> 4) != 6)
        return;
    out->srcIp = formatIpv6(ip + 8);
    out->dstIp = formatIpv6(ip + 24);
    quint8 next = ip[6];
    uint32_t offset = 40;
    // Skip common extension headers so we still reach TCP/UDP/ICMPv6.
    for (int depth = 0; depth < 4 && offset + 2 <= len; ++depth) {
        if (next == 0 || next == 43 || next == 60) {
            const uint32_t extLen = (static_cast<uint32_t>(ip[offset + 1]) + 1) * 8;
            if (offset + extLen > len)
                break;
            next = ip[offset];
            offset += extLen;
        } else if (next == 44) {
            if (offset + 8 > len)
                break;
            next = ip[offset];
            offset += 8;
        } else {
            break;
        }
    }
    parseTransport(next, ip + offset, len - offset, true, out);
}

void parseArp(const uint8_t *arp, uint32_t len, PacketSummary *out) {
    out->protocol = QStringLiteral("ARP");
    if (len < 28)
        return;
    const quint16 htype = readBe16(arp);
    const quint16 ptype = readBe16(arp + 2);
    if (htype != 1 || ptype != 0x0800 || arp[4] != 6 || arp[5] != 4)
        return;
    out->arpOp = readBe16(arp + 6);
    out->arpSenderMac = formatMac(arp + 8);
    out->arpSenderIp = formatIpv4(arp + 14);
    out->srcIp = out->arpSenderIp;
    out->dstIp = formatIpv4(arp + 24);
}

} // namespace

QJsonObject PacketSummary::toJson() const {
    QJsonObject obj;
    obj.insert(QStringLiteral("t"), timestampMs);
    obj.insert(QStringLiteral("len"), static_cast<qint64>(wireLength));
    obj.insert(QStringLiteral("p"), protocol);
    if (!srcIp.isEmpty())
        obj.insert(QStringLiteral("s"), srcIp);
    if (!dstIp.isEmpty())
        obj.insert(QStringLiteral("d"), dstIp);
    if (srcPort != 0)
        obj.insert(QStringLiteral("sp"), srcPort);
    if (dstPort != 0)
        obj.insert(QStringLiteral("dp"), dstPort);
    if (tcpFlags != 0)
        obj.insert(QStringLiteral("f"), tcpFlags);
    if (icmpType != 0 || icmpCode != 0) {
        obj.insert(QStringLiteral("it"), icmpType);
        obj.insert(QStringLiteral("ic"), icmpCode);
    }
    if (arpOp != 0) {
        obj.insert(QStringLiteral("ao"), arpOp);
        obj.insert(QStringLiteral("am"), arpSenderMac);
        obj.insert(QStringLiteral("ai"), arpSenderIp);
    }
    if (!dnsQuery.isEmpty()) {
        obj.insert(QStringLiteral("q"), dnsQuery);
        obj.insert(QStringLiteral("dq"), isDnsQuery);
    }
    return obj;
}

bool PacketSummary::fromJson(const QJsonObject &obj, PacketSummary *out) {
    if (!out || !obj.contains(QStringLiteral("p")))
        return false;
    *out = PacketSummary{};
    out->timestampMs = static_cast<qint64>(obj.value(QStringLiteral("t")).toDouble());
    out->wireLength = static_cast<quint32>(obj.value(QStringLiteral("len")).toInt());
    out->protocol = obj.value(QStringLiteral("p")).toString();
    out->srcIp = obj.value(QStringLiteral("s")).toString();
    out->dstIp = obj.value(QStringLiteral("d")).toString();
    out->srcPort = static_cast<quint16>(obj.value(QStringLiteral("sp")).toInt());
    out->dstPort = static_cast<quint16>(obj.value(QStringLiteral("dp")).toInt());
    out->tcpFlags = static_cast<quint8>(obj.value(QStringLiteral("f")).toInt());
    out->icmpType = static_cast<quint8>(obj.value(QStringLiteral("it")).toInt());
    out->icmpCode = static_cast<quint8>(obj.value(QStringLiteral("ic")).toInt());
    out->arpOp = static_cast<quint16>(obj.value(QStringLiteral("ao")).toInt());
    out->arpSenderMac = obj.value(QStringLiteral("am")).toString();
    out->arpSenderIp = obj.value(QStringLiteral("ai")).toString();
    out->dnsQuery = obj.value(QStringLiteral("q")).toString();
    out->isDnsQuery = obj.value(QStringLiteral("dq")).toBool();
    return true;
}

bool PacketParser::parse(int linkType, const uint8_t *data, uint32_t capLen, uint32_t wireLen,
                         qint64 timestampMs, PacketSummary *out) {
    if (!data || !out || capLen == 0)
        return false;

    *out = PacketSummary{};
    out->timestampMs = timestampMs;
    out->wireLength = wireLen;
    out->protocol = QStringLiteral("Other");

    uint32_t offset = 0;
    quint16 etherType = 0;

    if (linkType == DltEn10Mb) {
        if (capLen < 14)
            return true;
        etherType = readBe16(data + 12);
        offset = 14;
        while ((etherType == 0x8100 || etherType == 0x88A8) && offset + 4 <= capLen) {
            etherType = readBe16(data + offset + 2);
            offset += 4;
        }
    } else if (linkType == DltLinuxSll) {
        if (capLen < 16)
            return true;
        etherType = readBe16(data + 14);
        offset = 16;
    } else if (linkType == DltLinuxSll2) {
        if (capLen < 20)
            return true;
        etherType = readBe16(data);
        offset = 20;
    } else if (linkType == DltRaw || linkType == DltRawAlt) {
        const uint8_t version = data[0] >> 4;
        etherType = version == 4 ? 0x0800 : (version == 6 ? 0x86DD : 0);
        offset = 0;
    } else if (linkType == DltNull) {
        if (capLen < 4)
            return true;
        uint32_t family = 0;
        std::memcpy(&family, data, 4);
        etherType = family == 2 ? 0x0800 : ((family == 10 || family == 24 || family == 28 || family == 30) ? 0x86DD : 0);
        offset = 4;
    } else {
        return true;
    }

    if (offset >= capLen)
        return true;

    const uint8_t *payload = data + offset;
    const uint32_t payloadLen = capLen - offset;
    if (etherType == 0x0800)
        parseIpv4(payload, payloadLen, out);
    else if (etherType == 0x86DD)
        parseIpv6(payload, payloadLen, out);
    else if (etherType == 0x0806)
        parseArp(payload, payloadLen, out);

    return true;
}

QString PacketParser::formatTcpFlags(quint8 flags) {
    QStringList parts;
    if (flags & PacketSummary::TcpSyn)
        parts << QStringLiteral("SYN");
    if (flags & PacketSummary::TcpAck)
        parts << QStringLiteral("ACK");
    if (flags & PacketSummary::TcpFin)
        parts << QStringLiteral("FIN");
    if (flags & PacketSummary::TcpRst)
        parts << QStringLiteral("RST");
    if (flags & PacketSummary::TcpPsh)
        parts << QStringLiteral("PSH");
    if (flags & PacketSummary::TcpUrg)
        parts << QStringLiteral("URG");
    return parts.join(QChar(','));
}

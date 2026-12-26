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

QString sanitizeAscii(const uint8_t *p, uint32_t len) {
    QString s;
    s.reserve(static_cast<int>(len));
    for (uint32_t i = 0; i < len; ++i) {
        if (p[i] >= 32 && p[i] <= 126)
            s.append(QChar(p[i]));
    }
    return s.trimmed();
}

// Decodes the first DNS/mDNS question name while guarding against malformed pointer loops.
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

// Extracts the plaintext Server Name Indication (SNI) hostname from a TLS ClientHello
// so vendor/tracking endpoints remain visible even when DNS-over-HTTPS is used.
QString parseTlsSni(const uint8_t *tls, uint32_t len) {
    // TLS record header (5 bytes): ContentType=0x16 (Handshake), Version 0x03xx.
    if (len < 43 || tls[0] != 0x16 || tls[1] != 0x03)
        return {};
    // Handshake header (4 bytes): HandshakeType=0x01 (ClientHello).
    if (tls[5] != 0x01)
        return {};
    uint32_t pos = 5 + 4 + 2 + 32; // record + handshake + client_version + random
    if (pos >= len)
        return {};
    const uint8_t sessionLen = tls[pos];
    pos += 1 + sessionLen;
    if (pos + 2 > len)
        return {};
    const uint16_t cipherLen = readBe16(tls + pos);
    pos += 2 + cipherLen;
    if (pos + 1 > len)
        return {};
    const uint8_t compLen = tls[pos];
    pos += 1 + compLen;
    if (pos + 2 > len)
        return {};
    const uint16_t extTotalLen = readBe16(tls + pos);
    pos += 2;
    const uint32_t extEnd = std::min<uint32_t>(len, pos + extTotalLen);

    while (pos + 4 <= extEnd) {
        const uint16_t extType = readBe16(tls + pos);
        const uint16_t extLen = readBe16(tls + pos + 2);
        pos += 4;
        if (pos + extLen > extEnd)
            break;
        if (extType == 0x0000 && extLen >= 5) { // server_name extension
            uint32_t sPos = pos + 2; // skip server_name_list length
            while (sPos + 3 <= pos + extLen) {
                const uint8_t nameType = tls[sPos];
                const uint16_t nameLen = readBe16(tls + sPos + 1);
                sPos += 3;
                if (sPos + nameLen > pos + extLen)
                    break;
                if (nameType == 0x00 && nameLen > 0 && nameLen <= 253)
                    return sanitizeAscii(tls + sPos, nameLen).toLower();
                sPos += nameLen;
            }
        }
        pos += extLen;
    }
    return {};
}

// Extracts Option 12 (Host Name) and Option 60 (Vendor Class Identifier) from BOOTP/DHCP.
void parseDhcpOptions(const uint8_t *dhcp, uint32_t len, PacketSummary *out) {
    if (len < 240)
        return;
    // Standard DHCP magic cookie: 99.130.83.99 (0x63825363) at offset 236.
    if (dhcp[236] != 0x63 || dhcp[237] != 0x82 || dhcp[238] != 0x53 || dhcp[239] != 0x63)
        return;
    uint32_t pos = 240;
    while (pos < len) {
        const uint8_t opt = dhcp[pos++];
        if (opt == 0)
            continue;
        if (opt == 255)
            break;
        if (pos >= len)
            break;
        const uint8_t optLen = dhcp[pos++];
        if (pos + optLen > len)
            break;
        if (opt == 12 && optLen > 0 && optLen <= 64)
            out->dhcpHostname = sanitizeAscii(dhcp + pos, optLen);
        else if (opt == 60 && optLen > 0 && optLen <= 64)
            out->dhcpVendor = sanitizeAscii(dhcp + pos, optLen);
        pos += optLen;
    }
}

void parseTransport(quint8 proto, const uint8_t *payload, uint32_t len, bool ipv6, PacketSummary *out) {
    if (proto == 6) {
        out->protocol = QStringLiteral("TCP");
        if (len >= 14) {
            out->srcPort = readBe16(payload);
            out->dstPort = readBe16(payload + 2);
            out->tcpFlags = payload[13];
            const uint32_t tcpHdrLen = static_cast<uint32_t>((payload[12] >> 4) & 0x0F) * 4;
            if (tcpHdrLen >= 20 && tcpHdrLen < len && (out->dstPort == 443 || out->dstPort == 8443)) {
                out->tlsSni = parseTlsSni(payload + tcpHdrLen, len - tcpHdrLen);
            }
        }
    } else if (proto == 17) {
        out->protocol = QStringLiteral("UDP");
        if (len >= 8) {
            out->srcPort = readBe16(payload);
            out->dstPort = readBe16(payload + 2);
            const uint8_t *udpData = payload + 8;
            const uint32_t udpLen = len - 8;

            if ((out->srcPort == 53 || out->dstPort == 53) && udpLen >= 12) {
                const quint16 flags = readBe16(udpData + 2);
                const quint16 qdCount = readBe16(udpData + 4);
                out->protocol = QStringLiteral("DNS");
                out->isDnsQuery = (flags & 0x8000) == 0;
                if (qdCount > 0)
                    out->dnsQuery = parseDnsQname(udpData, udpLen);
            } else if ((out->srcPort == 5353 || out->dstPort == 5353) && udpLen >= 12) {
                const quint16 flags = readBe16(udpData + 2);
                const quint16 qdCount = readBe16(udpData + 4);
                const quint16 anCount = readBe16(udpData + 6);
                out->protocol = QStringLiteral("mDNS");
                out->isDnsQuery = (flags & 0x8000) == 0;
                if (qdCount > 0 || anCount > 0)
                    out->dnsQuery = parseDnsQname(udpData, udpLen);
            } else if ((out->srcPort == 67 || out->srcPort == 68 || out->dstPort == 67 || out->dstPort == 68)
                       && udpLen >= 240) {
                out->protocol = QStringLiteral("DHCP");
                parseDhcpOptions(udpData, udpLen, out);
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
    out->ttl = ip[8];
    out->srcIp = formatIpv4(ip + 12);
    out->dstIp = formatIpv4(ip + 16);
    parseTransport(ip[9], ip + ihl, len - ihl, false, out);
}

void parseIpv6(const uint8_t *ip, uint32_t len, PacketSummary *out) {
    if (len < 40 || (ip[0] >> 4) != 6)
        return;
    out->ttl = ip[7]; // Hop Limit
    out->srcIp = formatIpv6(ip + 8);
    out->dstIp = formatIpv6(ip + 24);
    quint8 next = ip[6];
    uint32_t offset = 40;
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
    if (!srcMac.isEmpty())
        obj.insert(QStringLiteral("sm"), srcMac);
    if (!dstMac.isEmpty())
        obj.insert(QStringLiteral("dm"), dstMac);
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
    if (ttl != 0)
        obj.insert(QStringLiteral("ttl"), ttl);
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
    if (!tlsSni.isEmpty())
        obj.insert(QStringLiteral("sni"), tlsSni);
    if (!dhcpHostname.isEmpty())
        obj.insert(QStringLiteral("dh"), dhcpHostname);
    if (!dhcpVendor.isEmpty())
        obj.insert(QStringLiteral("dv"), dhcpVendor);
    return obj;
}

bool PacketSummary::fromJson(const QJsonObject &obj, PacketSummary *out) {
    if (!out || !obj.contains(QStringLiteral("p")))
        return false;
    *out = PacketSummary{};
    out->timestampMs = static_cast<qint64>(obj.value(QStringLiteral("t")).toDouble());
    out->wireLength = static_cast<quint32>(obj.value(QStringLiteral("len")).toInt());
    out->protocol = obj.value(QStringLiteral("p")).toString();
    out->srcMac = obj.value(QStringLiteral("sm")).toString();
    out->dstMac = obj.value(QStringLiteral("dm")).toString();
    out->srcIp = obj.value(QStringLiteral("s")).toString();
    out->dstIp = obj.value(QStringLiteral("d")).toString();
    out->srcPort = static_cast<quint16>(obj.value(QStringLiteral("sp")).toInt());
    out->dstPort = static_cast<quint16>(obj.value(QStringLiteral("dp")).toInt());
    out->tcpFlags = static_cast<quint8>(obj.value(QStringLiteral("f")).toInt());
    out->ttl = static_cast<quint8>(obj.value(QStringLiteral("ttl")).toInt());
    out->icmpType = static_cast<quint8>(obj.value(QStringLiteral("it")).toInt());
    out->icmpCode = static_cast<quint8>(obj.value(QStringLiteral("ic")).toInt());
    out->arpOp = static_cast<quint16>(obj.value(QStringLiteral("ao")).toInt());
    out->arpSenderMac = obj.value(QStringLiteral("am")).toString();
    out->arpSenderIp = obj.value(QStringLiteral("ai")).toString();
    out->dnsQuery = obj.value(QStringLiteral("q")).toString();
    out->isDnsQuery = obj.value(QStringLiteral("dq")).toBool();
    out->tlsSni = obj.value(QStringLiteral("sni")).toString();
    out->dhcpHostname = obj.value(QStringLiteral("dh")).toString();
    out->dhcpVendor = obj.value(QStringLiteral("dv")).toString();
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
        out->dstMac = formatMac(data);
        out->srcMac = formatMac(data + 6);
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

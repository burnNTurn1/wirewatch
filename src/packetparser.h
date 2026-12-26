#pragma once

#include <QJsonObject>
#include <QString>
#include <QtGlobal>

#include <cstdint>

struct PacketSummary {
    qint64 timestampMs = 0;
    quint32 wireLength = 0;
    QString protocol; // TCP, UDP, DNS, ICMP, ICMPv6, ARP, Other
    QString srcIp;
    QString dstIp;
    quint16 srcPort = 0;
    quint16 dstPort = 0;
    quint8 tcpFlags = 0;
    quint8 icmpType = 0;
    quint8 icmpCode = 0;
    quint16 arpOp = 0; // 1 = request, 2 = reply
    QString arpSenderMac;
    QString arpSenderIp;
    QString dnsQuery;
    bool isDnsQuery = false;

    static constexpr quint8 TcpFin = 0x01;
    static constexpr quint8 TcpSyn = 0x02;
    static constexpr quint8 TcpRst = 0x04;
    static constexpr quint8 TcpPsh = 0x08;
    static constexpr quint8 TcpAck = 0x10;
    static constexpr quint8 TcpUrg = 0x20;

    QJsonObject toJson() const;
    static bool fromJson(const QJsonObject &obj, PacketSummary *out);
};

class PacketParser {
public:
    // Decodes a raw link-layer frame captured via libpcap into a compact summary.
    // Supports Ethernet (with optional 802.1Q VLAN), Linux SLL/SLL2, Raw IP, and Loopback.
    static bool parse(int linkType, const uint8_t *data, uint32_t capLen, uint32_t wireLen,
                      qint64 timestampMs, PacketSummary *out);

    static QString formatTcpFlags(quint8 flags);
};

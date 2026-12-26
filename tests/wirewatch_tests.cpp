#include <QDir>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QtTest>

#include "anomalyengine.h"
#include "backend.h"
#include "captureworker.h"
#include "devicefingerprint.h"
#include "filepicker.h"
#include "ollamaclient.h"
#include "packetparser.h"
#include "theme.h"
#include "translator.h"

#include <cstring>

namespace {

bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

// Helpers to build valid raw Ethernet frames and binary .pcap files for tests.
QByteArray makeEthIpv4Tcp(const QList<quint8> &srcIp, const QList<quint8> &dstIp,
                          quint16 srcPort, quint16 dstPort, quint8 tcpFlags) {
    QByteArray f(14 + 20 + 20, '\0');
    auto *b = reinterpret_cast<uint8_t *>(f.data());
    b[12] = 0x08; b[13] = 0x00; // IPv4
    b[14] = 0x45; // IPv4, IHL=5
    b[16] = 0x00; b[17] = 40;
    b[23] = 6; // TCP
    for (int i = 0; i < 4; ++i) {
        b[26 + i] = srcIp[i];
        b[30 + i] = dstIp[i];
    }
    b[34] = static_cast<uint8_t>(srcPort >> 8); b[35] = static_cast<uint8_t>(srcPort & 0xFF);
    b[36] = static_cast<uint8_t>(dstPort >> 8); b[37] = static_cast<uint8_t>(dstPort & 0xFF);
    b[46] = 0x50; // data offset 5
    b[47] = tcpFlags;
    return f;
}

QByteArray makeEthIpv4DnsQuery(const QList<quint8> &srcIp, const QList<quint8> &dstIp,
                               const QString &domain, bool withVlan = false) {
    QByteArray qname;
    for (const QString &label : domain.split('.')) {
        qname.append(static_cast<char>(label.size()));
        qname.append(label.toLatin1());
    }
    qname.append('\0');
    qname.append('\0'); qname.append('\x01'); // QTYPE A
    qname.append('\0'); qname.append('\x01'); // QCLASS IN

    QByteArray dns(12, '\0');
    dns[0] = 0x12; dns[1] = 0x34;
    dns[2] = 0x01; dns[3] = 0x00; // standard query
    dns[5] = 0x01; // QDCOUNT = 1
    dns.append(qname);

    const int ethLen = withVlan ? 18 : 14;
    const int udpLen = 8 + dns.size();
    const int ipLen = 20 + udpLen;
    QByteArray f(ethLen + ipLen, '\0');
    auto *b = reinterpret_cast<uint8_t *>(f.data());
    if (withVlan) {
        b[12] = 0x81; b[13] = 0x00;
        b[14] = 0x00; b[15] = 0x0A;
        b[16] = 0x08; b[17] = 0x00;
    } else {
        b[12] = 0x08; b[13] = 0x00;
    }
    uint8_t *ip = b + ethLen;
    ip[0] = 0x45;
    ip[2] = static_cast<uint8_t>(ipLen >> 8); ip[3] = static_cast<uint8_t>(ipLen & 0xFF);
    ip[9] = 17; // UDP
    for (int i = 0; i < 4; ++i) {
        ip[12 + i] = srcIp[i];
        ip[16 + i] = dstIp[i];
    }
    uint8_t *udp = ip + 20;
    udp[0] = 0xC0; udp[1] = 0x01; // src port 49153
    udp[2] = 0x00; udp[3] = 53;   // dst port 53
    udp[4] = static_cast<uint8_t>(udpLen >> 8); udp[5] = static_cast<uint8_t>(udpLen & 0xFF);
    std::memcpy(udp + 8, dns.constData(), static_cast<size_t>(dns.size()));
    return f;
}

QByteArray makeEthArp(const QList<quint8> &mac, const QList<quint8> &senderIp, const QList<quint8> &targetIp) {
    QByteArray f(14 + 28, '\0');
    auto *b = reinterpret_cast<uint8_t *>(f.data());
    b[12] = 0x08; b[13] = 0x06; // ARP
    uint8_t *arp = b + 14;
    arp[1] = 1; // Ethernet
    arp[2] = 0x08; arp[3] = 0x00; // IPv4
    arp[4] = 6; arp[5] = 4;
    arp[7] = 2; // Reply
    for (int i = 0; i < 6; ++i)
        arp[8 + i] = mac[i];
    for (int i = 0; i < 4; ++i) {
        arp[14 + i] = senderIp[i];
        arp[24 + i] = targetIp[i];
    }
    return f;
}

void writeLe32(QByteArray *buf, quint32 v) {
    char c[4] = {
        static_cast<char>(v & 0xFF),
        static_cast<char>((v >> 8) & 0xFF),
        static_cast<char>((v >> 16) & 0xFF),
        static_cast<char>((v >> 24) & 0xFF),
    };
    buf->append(c, 4);
}

void writeLe16(QByteArray *buf, quint16 v) {
    char c[2] = { static_cast<char>(v & 0xFF), static_cast<char>((v >> 8) & 0xFF) };
    buf->append(c, 2);
}

bool writeSyntheticPcap(const QString &path, const QList<QPair<quint32, QByteArray>> &frames) {
    QByteArray data;
    // Standard little-endian libpcap global header (DLT_EN10MB = 1).
    writeLe32(&data, 0xa1b2c3d4);
    writeLe16(&data, 2);
    writeLe16(&data, 4);
    writeLe32(&data, 0);
    writeLe32(&data, 0);
    writeLe32(&data, 65535);
    writeLe32(&data, 1);
    for (const auto &entry : frames) {
        writeLe32(&data, entry.first);
        writeLe32(&data, 0);
        writeLe32(&data, static_cast<quint32>(entry.second.size()));
        writeLe32(&data, static_cast<quint32>(entry.second.size()));
        data.append(entry.second);
    }
    return write(path, data);
}

class FakeFilePicker : public FilePicker {
public:
    QString nextOpenPath;
    QString nextSavePath;
    explicit FakeFilePicker(QObject *parent = nullptr) : FilePicker(parent) {}

    void openFile(const QString &, const QString &, const QStringList &, Callback done) override {
        if (done)
            done(nextOpenPath, {});
    }
    void saveFile(const QString &, const QString &, const QStringList &, const QStringList &, Callback) {}
    void saveFile(const QString &, const QString &, const QString &, const QStringList &, Callback done) override {
        if (done)
            done(nextSavePath, {});
    }
};

// Minimal local HTTP server mimicking Ollama's /api/tags and /api/chat on 127.0.0.1.
class FakeOllamaServer : public QObject {
    Q_OBJECT
public:
    QTcpServer server;
    QByteArray tagsJson = R"({"models":[{"name":"qwen3:4b-gpu"},{"name":"qwen3.5:9b"}]})";
    QByteArray chatJson =
        QByteArray("{\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"overall_verdict\\\":\\\"suspicious\\\",\\\"confidence\\\":\\\"high\\\",\\\"summary\\\":\\\"Detected active port scanning and excessive Roku telemetry on the LAN.\\\",\"},\"done\":false}\n")
        + QByteArray("{\"message\":{\"role\":\"assistant\",\"content\":\"\\\"device_guesses\\\":[{\\\"ip\\\":\\\"192.0.2.15\\\",\\\"device_type\\\":\\\"Apple MacBook\\\",\\\"category\\\":\\\"computer\\\",\\\"confidence\\\":\\\"high\\\",\\\"reasoning\\\":\\\"Apple OUI and TTL 64.\\\",\\\"data_risk\\\":\\\"normal\\\"}],\"},\"done\":false}\n")
        + QByteArray("{\"message\":{\"role\":\"assistant\",\"content\":\"\\\"anomaly_reviews\\\":[{\\\"id\\\":\\\"A-001\\\",\\\"verdict\\\":\\\"malicious\\\",\\\"reason\\\":\\\"Sequential SYN probes across 18 ports indicate active reconnaissance.\\\",\\\"recommendation\\\":\\\"Block source host 198.51.100.42 at the firewall.\\\"}],\"},\"done\":false}\n")
        + QByteArray("{\"message\":{\"role\":\"assistant\",\"content\":\"\\\"discovered_anomalies\\\":[{\\\"title\\\":\\\"Idle Roku ACR telemetry upload\\\",\\\"category\\\":\\\"privacy\\\",\\\"severity\\\":\\\"medium\\\",\\\"verdict\\\":\\\"suspicious\\\",\\\"src_ip\\\":\\\"192.0.2.20\\\",\\\"dst_ip\\\":\\\"203.0.113.88\\\",\\\"protocol\\\":\\\"TCP\\\",\\\"dst_port\\\":443,\\\"reason\\\":\\\"Smart TV sending periodic viewing logs to commercial tracker.\\\",\\\"recommendation\\\":\\\"Block scribe.logs.roku.com in DNS or firewall.\\\"}]}\"},\"done\":true}\n");
    QByteArray lastChatBody;

    bool start() {
        connect(&server, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *sock = server.nextPendingConnection()) {
                auto *buf = new QByteArray;
                connect(sock, &QTcpSocket::readyRead, sock, [this, sock, buf] {
                    buf->append(sock->readAll());
                    const int hdrEnd = buf->indexOf("\r\n\r\n");
                    if (hdrEnd < 0)
                        return;
                    const QByteArray headers = buf->left(hdrEnd);
                    int contentLen = 0;
                    for (const QByteArray &line : headers.split('\n')) {
                        if (line.toLower().startsWith("content-length:"))
                            contentLen = line.mid(15).trimmed().toInt();
                    }
                    if (buf->size() < hdrEnd + 4 + contentLen)
                        return;

                    const QByteArray body = buf->mid(hdrEnd + 4, contentLen);
                    QByteArray respBody;
                    if (headers.startsWith("GET /api/tags")) {
                        respBody = tagsJson;
                    } else if (headers.startsWith("POST /api/chat")) {
                        lastChatBody = body;
                        respBody = chatJson;
                    } else {
                        respBody = R"({"error":"not found"})";
                    }
                    const QByteArray resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + QByteArray::number(respBody.size()) + "\r\nConnection: close\r\n\r\n" + respBody;
                    sock->write(resp);
                    sock->flush();
                    sock->disconnectFromHost();
                    delete buf;
                });
                connect(sock, &QTcpSocket::disconnected, sock, &QObject::deleteLater);
            }
        });
        return server.listen(QHostAddress::LocalHost, 0);
    }

    QUrl url() const {
        return QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort()));
    }
};

} // namespace

class WirewatchTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void packetParserDecodesTcpDnsAndArp() {
        PacketSummary tcp;
        const QByteArray tcpFrame = makeEthIpv4Tcp({198, 51, 100, 10}, {203, 0, 113, 20}, 51234, 443,
                                                   PacketSummary::TcpSyn);
        QVERIFY(PacketParser::parse(1, reinterpret_cast<const uint8_t *>(tcpFrame.constData()),
                                    static_cast<uint32_t>(tcpFrame.size()), static_cast<uint32_t>(tcpFrame.size()),
                                    1700000000000LL, &tcp));
        QCOMPARE(tcp.protocol, QString("TCP"));
        QCOMPARE(tcp.srcIp, QString("198.51.100.10"));
        QCOMPARE(tcp.dstIp, QString("203.0.113.20"));
        QCOMPARE(tcp.srcPort, quint16(51234));
        QCOMPARE(tcp.dstPort, quint16(443));
        QCOMPARE(tcp.tcpFlags, PacketSummary::TcpSyn);

        PacketSummary roundtrip;
        QVERIFY(PacketSummary::fromJson(tcp.toJson(), &roundtrip));
        QCOMPARE(roundtrip.srcIp, tcp.srcIp);
        QCOMPARE(roundtrip.dstPort, tcp.dstPort);
        QCOMPARE(roundtrip.tcpFlags, tcp.tcpFlags);

        // VLAN-tagged UDP/53 DNS query.
        PacketSummary dns;
        const QByteArray dnsFrame = makeEthIpv4DnsQuery({192, 0, 2, 5}, {192, 0, 2, 1},
                                                        QStringLiteral("example.test"), true);
        QVERIFY(PacketParser::parse(1, reinterpret_cast<const uint8_t *>(dnsFrame.constData()),
                                    static_cast<uint32_t>(dnsFrame.size()), static_cast<uint32_t>(dnsFrame.size()),
                                    1700000001000LL, &dns));
        QCOMPARE(dns.protocol, QString("DNS"));
        QVERIFY(dns.isDnsQuery);
        QCOMPARE(dns.dnsQuery, QString("example.test"));

        PacketSummary arp;
        const QByteArray arpFrame = makeEthArp({0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03},
                                               {192, 0, 2, 1}, {192, 0, 2, 5});
        QVERIFY(PacketParser::parse(1, reinterpret_cast<const uint8_t *>(arpFrame.constData()),
                                    static_cast<uint32_t>(arpFrame.size()), static_cast<uint32_t>(arpFrame.size()),
                                    1700000002000LL, &arp));
        QCOMPARE(arp.protocol, QString("ARP"));
        QCOMPARE(arp.arpSenderMac, QString("aa:bb:cc:01:02:03"));
        QCOMPARE(arp.arpSenderIp, QString("192.0.2.1"));
    }

    void passiveFingerprintingAndVendorTelemetryDetection() {
        QCOMPARE(DeviceFingerprint::lookupOuiVendor("ac:de:48:00:11:22"), QString("Apple"));
        QCOMPARE(DeviceFingerprint::lookupOuiVendor("b0:a7:37:aa:bb:cc"), QString("Roku"));
        QVERIFY(DeviceFingerprint::isRandomizedMac("02:aa:bb:cc:dd:ee"));
        QVERIFY(!DeviceFingerprint::isRandomizedMac("ac:de:48:00:11:22"));
        QVERIFY(DeviceFingerprint::matchVendorTelemetryDomain("scribe.logs.roku.com").matched);
        QVERIFY(DeviceFingerprint::matchVendorTelemetryDomain("events.data.microsoft.com").matched);
        QVERIFY(!DeviceFingerprint::matchVendorTelemetryDomain("archlinux.org").matched);

        // Minimal Ethernet + IPv4 + TCP + TLS ClientHello carrying SNI = scribe.logs.roku.com.
        const QByteArray host = "scribe.logs.roku.com";
        QByteArray sniExt;
        sniExt.append('\x00'); sniExt.append('\x00');
        const quint16 sniExtLen = static_cast<quint16>(host.size() + 5);
        sniExt.append(static_cast<char>(sniExtLen >> 8)); sniExt.append(static_cast<char>(sniExtLen & 0xFF));
        const quint16 listLen = static_cast<quint16>(host.size() + 3);
        sniExt.append(static_cast<char>(listLen >> 8)); sniExt.append(static_cast<char>(listLen & 0xFF));
        sniExt.append('\x00');
        sniExt.append(static_cast<char>(host.size() >> 8)); sniExt.append(static_cast<char>(host.size() & 0xFF));
        sniExt.append(host);

        QByteArray chBody;
        chBody.append('\x03'); chBody.append('\x03');
        chBody.append(QByteArray(32, '\x11'));
        chBody.append('\x00');
        chBody.append('\x00'); chBody.append('\x02'); chBody.append('\x13'); chBody.append('\x01');
        chBody.append('\x01'); chBody.append('\x00');
        chBody.append(static_cast<char>(sniExt.size() >> 8)); chBody.append(static_cast<char>(sniExt.size() & 0xFF));
        chBody.append(sniExt);

        QByteArray hs;
        hs.append('\x01'); hs.append('\x00');
        hs.append(static_cast<char>(chBody.size() >> 8));
        hs.append(static_cast<char>(chBody.size() & 0xFF));
        hs.append(chBody);

        QByteArray tlsRecord;
        tlsRecord.append('\x16'); tlsRecord.append('\x03'); tlsRecord.append('\x01');
        tlsRecord.append(static_cast<char>(hs.size() >> 8));
        tlsRecord.append(static_cast<char>(hs.size() & 0xFF));
        tlsRecord.append(hs);

        QByteArray frame = makeEthIpv4Tcp({192, 0, 2, 20}, {203, 0, 113, 88}, 52000, 443, PacketSummary::TcpPsh | PacketSummary::TcpAck);
        auto *b = reinterpret_cast<uint8_t *>(frame.data());
        b[6] = 0xb0; b[7] = 0xa7; b[8] = 0x37; b[9] = 0x11; b[10] = 0x22; b[11] = 0x33;
        b[22] = 64;
        frame.append(tlsRecord);
        const quint16 ipLen = static_cast<quint16>(frame.size() - 14);
        frame[16] = static_cast<char>(ipLen >> 8);
        frame[17] = static_cast<char>(ipLen & 0xFF);

        PacketSummary pkt;
        QVERIFY(PacketParser::parse(1, reinterpret_cast<const uint8_t *>(frame.constData()),
                                    static_cast<uint32_t>(frame.size()), static_cast<uint32_t>(frame.size()),
                                    1700000005000LL, &pkt));
        QCOMPARE(pkt.srcMac, QString("b0:a7:37:11:22:33"));
        QCOMPARE(pkt.ttl, quint8(64));
        QCOMPARE(pkt.tlsSni, QString("scribe.logs.roku.com"));

        AnomalyEngine engine;
        engine.reset(QStringLiteral("eth0"), 1700000000000LL);
        QVERIFY(engine.ingest(pkt));
        QCOMPARE(engine.privacyAnomalyCount(), 1);
        QCOMPARE(engine.anomalies().first().category, QString("privacy"));
        QCOMPARE(engine.anomalies().first().type, QString("vendor_telemetry"));
        QVERIFY(engine.networkNodes().size() >= 2);
        QCOMPARE(engine.networkNodes().first().toMap().value("ouiVendor").toString(), QString("Roku"));
        QCOMPARE(engine.networkEdges().size(), 1);
    }

    void anomalyEngineFlagsAllCoreAbnormalities() {
        AnomalyEngine engine;
        engine.reset(QStringLiteral("eth0"), 1000);

        // 1. Port scan (18 distinct ports from one host).
        for (quint16 p = 1000; p < 1018; ++p) {
            PacketSummary pkt;
            pkt.timestampMs = 1000 + p;
            pkt.wireLength = 64;
            pkt.protocol = QStringLiteral("TCP");
            pkt.srcIp = QStringLiteral("198.51.100.42");
            pkt.dstIp = QStringLiteral("203.0.113.10");
            pkt.srcPort = 54321;
            pkt.dstPort = p;
            pkt.tcpFlags = PacketSummary::TcpSyn;
            engine.ingest(pkt);
        }

        // 2. ARP spoofing (same IP changes MAC).
        PacketSummary arp1;
        arp1.timestampMs = 2000;
        arp1.wireLength = 42;
        arp1.protocol = QStringLiteral("ARP");
        arp1.arpOp = 2;
        arp1.arpSenderIp = QStringLiteral("192.0.2.1");
        arp1.arpSenderMac = QStringLiteral("aa:bb:cc:00:00:01");
        arp1.srcIp = arp1.arpSenderIp;
        engine.ingest(arp1);

        PacketSummary arp2 = arp1;
        arp2.timestampMs = 2500;
        arp2.arpSenderMac = QStringLiteral("de:ad:be:ef:00:99");
        engine.ingest(arp2);

        // 3. Suspicious high-entropy long DNS query.
        PacketSummary dns;
        dns.timestampMs = 3000;
        dns.wireLength = 140;
        dns.protocol = QStringLiteral("DNS");
        dns.srcIp = QStringLiteral("192.0.2.25");
        dns.dstIp = QStringLiteral("192.0.2.1");
        dns.dstPort = 53;
        dns.isDnsQuery = true;
        dns.dnsQuery = QStringLiteral("a9f4c8e2b71d60a3f9c2e4b817d5a3e6c9f0b2481d.tunnel.example.test");
        engine.ingest(dns);

        // 4. High-risk port (4444).
        PacketSummary shell;
        shell.timestampMs = 3500;
        shell.wireLength = 64;
        shell.protocol = QStringLiteral("TCP");
        shell.srcIp = QStringLiteral("192.0.2.25");
        shell.dstIp = QStringLiteral("203.0.113.77");
        shell.srcPort = 51000;
        shell.dstPort = 4444;
        shell.tcpFlags = PacketSummary::TcpSyn;
        engine.ingest(shell);

        // 5. Periodic beaconing (7 SYNs spaced exactly 10 seconds apart).
        for (int i = 0; i < 7; ++i) {
            PacketSummary beacon;
            beacon.timestampMs = 10000 + i * 10000;
            beacon.wireLength = 64;
            beacon.protocol = QStringLiteral("TCP");
            beacon.srcIp = QStringLiteral("192.0.2.25");
            beacon.dstIp = QStringLiteral("203.0.113.99");
            beacon.srcPort = static_cast<quint16>(40000 + i);
            beacon.dstPort = 8443;
            beacon.tcpFlags = PacketSummary::TcpSyn;
            engine.ingest(beacon);
        }

        QSet<QString> types;
        for (const AnomalyRecord &rec : engine.anomalies())
            types.insert(rec.type);
        QVERIFY(types.contains("port_scan"));
        QVERIFY(types.contains("arp_spoof"));
        QVERIFY(types.contains("dns_anomaly"));
        QVERIFY(types.contains("suspicious_port"));
        QVERIFY(types.contains("beaconing"));

        const QJsonObject digest = engine.buildSessionDigest(7200);
        QCOMPARE(digest.value("planned_duration_seconds").toInt(), 7200);
        QVERIFY(digest.value("flagged_anomalies").toArray().size() >= 5);
        QVERIFY(digest.value("top_flows").toArray().size() >= 1);
        QVERIFY(digest.value("unusual_port_flows").toArray().size() >= 1);
        QVERIFY(digest.value("rare_or_notable_dns").toArray().size() >= 1);
        QVERIFY(digest.value("timeline").toArray().size() >= 1);
    }

    void sessionDigestCapturesSlowAsymmetricUploadAndRareDnsForLlm() {
        AnomalyEngine engine;
        engine.reset(QStringLiteral("eth0"), 1700000000000LL);

        // Slow, steady 120 KB upload on non-standard port 8888 over 60s (never trips rate-spike rules).
        PacketSummary syn;
        syn.timestampMs = 1700000000000LL;
        syn.wireLength = 64;
        syn.protocol = QStringLiteral("TCP");
        syn.srcIp = QStringLiteral("192.0.2.15");
        syn.dstIp = QStringLiteral("203.0.113.88");
        syn.srcPort = 51000;
        syn.dstPort = 8888;
        syn.tcpFlags = PacketSummary::TcpSyn;
        engine.ingest(syn);

        for (int i = 0; i < 100; ++i) {
            PacketSummary out;
            out.timestampMs = 1700000001000LL + i * 500;
            out.wireLength = 1200;
            out.protocol = QStringLiteral("TCP");
            out.srcIp = QStringLiteral("192.0.2.15");
            out.dstIp = QStringLiteral("203.0.113.88");
            out.srcPort = 51000;
            out.dstPort = 8888;
            out.tcpFlags = PacketSummary::TcpAck;
            engine.ingest(out);
        }

        // Frequent benign DNS vs one rare suspicious domain queried only once.
        for (int i = 0; i < 25; ++i) {
            PacketSummary common;
            common.timestampMs = 1700000005000LL + i * 100;
            common.wireLength = 80;
            common.protocol = QStringLiteral("DNS");
            common.srcIp = QStringLiteral("192.0.2.15");
            common.dstIp = QStringLiteral("192.0.2.1");
            common.dstPort = 53;
            common.isDnsQuery = true;
            common.dnsQuery = QStringLiteral("common%1.example.test").arg(i % 22);
            engine.ingest(common);
        }
        PacketSummary rare;
        rare.timestampMs = 1700000040000LL;
        rare.wireLength = 90;
        rare.protocol = QStringLiteral("DNS");
        rare.srcIp = QStringLiteral("192.0.2.15");
        rare.dstIp = QStringLiteral("192.0.2.1");
        rare.dstPort = 53;
        rare.isDnsQuery = true;
        rare.dnsQuery = QStringLiteral("x9k2m7q4.drop.example.xyz");
        engine.ingest(rare);

        // No deterministic rules tripped, yet the digest hands both signals to the local LLM.
        QCOMPARE(engine.activeAnomalyCount(), 0);
        const QJsonObject digest = engine.buildSessionDigest(7200);
        QCOMPARE(digest.value("asymmetric_upload_flows").toArray().size(), 1);
        QCOMPARE(digest.value("unusual_port_flows").toArray().size(), 1);
        bool foundRareDomain = false;
        for (const QJsonValue &v : digest.value("rare_or_notable_dns").toArray()) {
            if (v.toObject().value("domain").toString() == QStringLiteral("x9k2m7q4.drop.example.xyz"))
                foundRareDomain = true;
        }
        QVERIFY(foundRareDomain);
    }

    void anomalyEngineFlagsTrafficSpikeAfterWarmup() {
        AnomalyEngine engine;
        engine.reset(QStringLiteral("eth0"), 100000);
        // 16 seconds of steady modest traffic (~5 KB/s).
        for (int sec = 100; sec < 116; ++sec) {
            PacketSummary pkt;
            pkt.timestampMs = sec * 1000LL;
            pkt.wireLength = 5000;
            pkt.protocol = QStringLiteral("TCP");
            pkt.srcIp = QStringLiteral("192.0.2.10");
            pkt.dstIp = QStringLiteral("203.0.113.5");
            engine.ingest(pkt);
        }
        // Sudden 3 MB/s surge in second 116.
        for (int i = 0; i < 2000; ++i) {
            PacketSummary pkt;
            pkt.timestampMs = 116000;
            pkt.wireLength = 1500;
            pkt.protocol = QStringLiteral("UDP");
            pkt.srcIp = QStringLiteral("192.0.2.10");
            pkt.dstIp = QStringLiteral("203.0.113.5");
            engine.ingest(pkt);
        }
        // Advance clock by 1s to flush the spike bucket.
        PacketSummary flushPkt;
        flushPkt.timestampMs = 117000;
        flushPkt.wireLength = 64;
        flushPkt.protocol = QStringLiteral("TCP");
        engine.ingest(flushPkt);

        bool hasSpike = false;
        for (const AnomalyRecord &rec : engine.anomalies())
            if (rec.type == QStringLiteral("traffic_spike"))
                hasSpike = true;
        QVERIFY(hasSpike);
    }

    void ollamaClientEnforcesLocalOnlyAndParsesReview() {
        QVERIFY(OllamaClient::isLocalEndpoint(QUrl("http://127.0.0.1:11434")));
        QVERIFY(OllamaClient::isLocalEndpoint(QUrl("http://localhost:11434")));
        QVERIFY(!OllamaClient::isLocalEndpoint(QUrl("https://generativelanguage.googleapis.com")));
        QVERIFY(!OllamaClient::isLocalEndpoint(QUrl("http://192.168.1.50:11434")));

        FakeOllamaServer fake;
        QVERIFY(fake.start());

        QTemporaryDir dir;
        auto *picker = new FakeFilePicker;
        Backend backend(nullptr, fake.url(), picker, true);

        // Auto-discovers models and prefers qwen3.5:9b first.
        QTRY_VERIFY(backend.ollamaAvailable());
        QCOMPARE(backend.selectedModel(), QString("qwen3.5:9b"));

        // Feed synthetic port scan + LAN host packets, then run post-scan local AI analysis.
        PacketSummary lanHost;
        lanHost.timestampMs = 1700000000000LL;
        lanHost.wireLength = 128;
        lanHost.protocol = QStringLiteral("TCP");
        lanHost.srcMac = QStringLiteral("ac:de:48:00:11:22");
        lanHost.srcIp = QStringLiteral("192.0.2.15");
        lanHost.dstIp = QStringLiteral("203.0.113.10");
        lanHost.dstPort = 443;
        lanHost.ttl = 64;
        backend.ingestPacketForTest(lanHost);

        for (quint16 p = 2000; p < 2018; ++p) {
            PacketSummary pkt;
            pkt.timestampMs = 1700000000000LL + p;
            pkt.wireLength = 64;
            pkt.protocol = QStringLiteral("TCP");
            pkt.srcIp = QStringLiteral("198.51.100.42");
            pkt.dstIp = QStringLiteral("203.0.113.10");
            pkt.srcPort = 54000;
            pkt.dstPort = p;
            pkt.tcpFlags = PacketSummary::TcpSyn;
            backend.ingestPacketForTest(pkt);
        }
        QCOMPARE(backend.activeAnomalyCount(), 1);

        backend.analyzeWithLocalAi();
        QTRY_COMPARE(backend.aiVerdict(), QString("suspicious"));
        QCOMPARE(backend.aiConfidence(), QString("high"));
        QCOMPARE(backend.aiModelUsed(), QString("qwen3.5:9b"));
        QVERIFY(backend.aiSummary().contains("port scanning"));
        QCOMPARE(backend.aiAdditionalFindings().size(), 1);
        QCOMPARE(backend.aiDiscoveredCount(), 1);
        QCOMPARE(backend.activeAnomalyCount(), 2);
        QCOMPARE(backend.visibleAnomalies().at(0).toMap().value("aiVerdict").toString(), QString("malicious"));
        QCOMPARE(backend.visibleAnomalies().at(1).toMap().value("aiDetected").toBool(), true);
        QCOMPARE(backend.visibleAnomalies().at(1).toMap().value("category").toString(), QString("privacy"));
        backend.selectDevice(QStringLiteral("192.0.2.15"));
        QCOMPARE(backend.selectedDevice().value("aiDeviceType").toString(), QString("Apple MacBook"));
        QCOMPARE(backend.selectedDevice().value("category").toString(), QString("computer"));

        // Verify the JSON sent to Ollama requested streaming, think=false, dynamic num_ctx, and num_predict.
        const QJsonObject sent = QJsonDocument::fromJson(fake.lastChatBody).object();
        QCOMPARE(sent.value("model").toString(), QString("qwen3.5:9b"));
        QCOMPARE(sent.value("stream").toBool(false), true);
        QCOMPARE(sent.value("think").toBool(true), false);
        QVERIFY(sent.value("options").toObject().value("num_ctx").toInt() >= 4096);
        QVERIFY(sent.value("options").toObject().value("num_ctx").toInt() <= 16384);
        QCOMPARE(sent.value("options").toObject().value("num_predict").toInt(), 1800);
        QVERIFY(backend.aiTokensGenerated() >= 4);

        // Export full report atomically and verify it contains both digest and local AI review.
        const QString reportPath = dir.filePath("report.json");
        QVERIFY(backend.exportReportToFile(reportPath));
        const QJsonObject saved = readCatalog(reportPath);
        QCOMPARE(saved.value("application").toString(), QString("wirewatch"));
        QCOMPARE(saved.value("local_ai_review").toObject().value("model").toString(), QString("qwen3.5:9b"));
    }

    void ollamaClientCancelInFlightDoesNotCrash() {
        // Hold the socket open without replying so cancel() aborts an active QNetworkReply.
        QTcpServer stallingServer;
        QVERIFY(stallingServer.listen(QHostAddress::LocalHost, 0));
        QList<QTcpSocket *> held;
        connect(&stallingServer, &QTcpServer::newConnection, this, [&] {
            while (QTcpSocket *s = stallingServer.nextPendingConnection())
                held.append(s);
        });

        const QUrl url(QStringLiteral("http://127.0.0.1:%1").arg(stallingServer.serverPort()));
        OllamaClient client(url);
        client.refreshModels();
        client.refreshModels(); // Re-entrant abort of in-flight tags request must not crash.

        client.analyzeSession(QStringLiteral("qwen3.5:9b"), QJsonObject{{QStringLiteral("total_packets"), 10}});
        QVERIFY(client.isBusy());
        client.cancel(); // Must clear pointer safely even though abort() emits finished() synchronously.
        QVERIFY(!client.isBusy());
        QTest::qWait(50);

        qDeleteAll(held);
    }

    void backendLoadsPcapAndSupportsUndoRedo() {
        QTemporaryDir dir;
        const QString pcapPath = dir.filePath("sample.pcap");
        QList<QPair<quint32, QByteArray>> frames;
        for (quint16 p = 100; p < 118; ++p)
            frames.append({1700000000u + p, makeEthIpv4Tcp({198, 51, 100, 7}, {203, 0, 113, 8}, 55555, p, PacketSummary::TcpSyn)});
        frames.append({1700000200u, makeEthArp({0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33}, {192, 0, 2, 1}, {192, 0, 2, 9})});
        frames.append({1700000205u, makeEthArp({0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}, {192, 0, 2, 1}, {192, 0, 2, 9})});
        QVERIFY(writeSyntheticPcap(pcapPath, frames));

        Backend backend(nullptr, QUrl("http://127.0.0.1:1"), new FakeFilePicker, false);
        QVERIFY(backend.loadPcapFile(pcapPath));
        QCOMPARE(backend.state(), QString("completed"));
        QVERIFY(backend.hasRecordedPcap());
        QCOMPARE(backend.totalPackets(), 20);
        QCOMPARE(backend.activeAnomalyCount(), 2);

        const QString savedPcap = dir.filePath("saved-copy.pcap");
        QVERIFY(backend.savePcapToFile(savedPcap));
        QVERIFY(QFileInfo(savedPcap).size() == QFileInfo(pcapPath).size());
        AnomalyEngine reloadEngine;
        QVERIFY(CaptureWorker::analyzePcapFile(savedPcap, &reloadEngine));
        QCOMPARE(reloadEngine.totalPackets(), 20);

        backend.dismissSelected();
        QCOMPARE(backend.activeAnomalyCount(), 1);
        QVERIFY(backend.canUndo());

        backend.undo();
        QCOMPARE(backend.activeAnomalyCount(), 2);
        QVERIFY(backend.canRedo());

        backend.redo();
        QCOMPARE(backend.activeAnomalyCount(), 1);
    }

    void backendRunsPostScanAiAfterCaptureCompletesAndReportsPermissionErrors() {
        FakeOllamaServer fake;
        QVERIFY(fake.start());

        QTemporaryDir dir;
        // Fake capture helper that emits 18 port-scan packets and exits 0.
        const QString okHelper = dir.filePath("fake-capture-ok.sh");
        QByteArray script = "#!/bin/bash\n"
                            "echo '{\"type\":\"started\",\"mode\":\"live\",\"interface\":\"eth0\"}'\n"
                            "for p in $(seq 3000 3017); do\n"
                            "  echo \"{\\\"type\\\":\\\"pkt\\\",\\\"t\\\":1700000000000,\\\"len\\\":64,\\\"p\\\":\\\"TCP\\\",\\\"s\\\":\\\"198.51.100.42\\\",\\\"d\\\":\\\"203.0.113.10\\\",\\\"sp\\\":50000,\\\"dp\\\":$p,\\\"f\\\":2}\"\n"
                            "done\n"
                            "echo '{\"type\":\"done\",\"packets\":18}'\n";
        QVERIFY(write(okHelper, script));
        QFile::setPermissions(okHelper, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);

        Backend backend(nullptr, fake.url(), new FakeFilePicker, true);
        QTRY_VERIFY(backend.ollamaAvailable());
        backend.setCaptureHelperForTest(okHelper, false);

        backend.startScan();
        // When the timed scan completes naturally, local Ollama review triggers automatically.
        QTRY_COMPARE_WITH_TIMEOUT(backend.state(), QString("completed"), 5000);
        QTRY_COMPARE_WITH_TIMEOUT(backend.aiVerdict(), QString("suspicious"), 5000);
        QCOMPARE(backend.totalPackets(), 18);

        // Permission-denied helper (exit code 13) reports error visibly, never silently degrades.
        const QString permHelper = dir.filePath("fake-capture-perm.sh");
        QVERIFY(write(permHelper, "#!/bin/bash\n"
                                  "echo '{\"error\":\"permission_denied\",\"message\":\"Operation not permitted\"}' >&2\n"
                                  "exit 13\n"));
        QFile::setPermissions(permHelper, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        backend.setCaptureHelperForTest(permHelper, false);

        backend.startScan();
        QTRY_COMPARE_WITH_TIMEOUT(backend.state(), QString("error"), 5000);
        QCOMPARE(backend.errorCode(), QString("permission_denied"));
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void windowLoadsAndAnswersTheKeyboard() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());

        FakeOllamaServer fakeOllama;
        QVERIFY(fakeOllama.start());
        Backend backend(nullptr, fakeOllama.url(), new FakeFilePicker, true);
        QTRY_VERIFY(backend.ollamaAvailable());

        // Default planned duration is 2 hours (7200s).
        QCOMPARE(backend.plannedDurationSeconds(), 7200);

        const QString pcapPath = dir.filePath("ui-sample.pcap");
        QList<QPair<quint32, QByteArray>> frames;
        for (quint16 p = 1000; p < 1018; ++p)
            frames.append({1700000000u + p, makeEthIpv4Tcp({198, 51, 100, 42}, {203, 0, 113, 10}, 51000, p, PacketSummary::TcpSyn)});
        QVERIFY(writeSyntheticPcap(pcapPath, frames));
        QVERIFY(backend.loadPcapFile(pcapPath));

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        // Primary highlighted button text reads on the accent.
        auto *scanButton = item(window->contentItem(), "scanButton");
        QVERIFY(scanButton);
        QCOMPARE(scanButton->property("contentItem").value<QQuickItem *>()->property("color").value<QColor>(),
                 theme.accentForeground());

        // Keyboard shortcuts: A triggers local Ollama review (promotes AI-discovered abnormality too).
        QTest::keyClick(window, Qt::Key_A);
        QTRY_COMPARE(backend.aiVerdict(), QString("suspicious"));
        QCOMPARE(backend.activeAnomalyCount(), 2);

        // M opens Network map tab (index 1); Down selects anomaly & switches to detail tab (index 2).
        QTest::keyClick(window, Qt::Key_M);
        QCOMPARE(window->property("detailTab").toInt(), 1);
        QTest::keyClick(window, Qt::Key_Down);
        QCOMPARE(window->property("detailTab").toInt(), 2);
        QTest::keyClick(window, Qt::Key_D);
        QCOMPARE(backend.activeAnomalyCount(), 1);
        QTest::keyClick(window, Qt::Key_Z, Qt::ControlModifier);
        QCOMPARE(backend.activeAnomalyCount(), 2);

        // Tab cycles from detail (2) back to overview (0); ? opens shortcuts overlay; Escape closes it.
        QTest::keyClick(window, Qt::Key_Tab);
        QCOMPARE(window->property("detailTab").toInt(), 0);

        auto *help = window->findChild<QObject *>("help");
        QVERIFY(help);
        QTest::keyClick(window, '?');
        QTRY_VERIFY(help->property("opened").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!help->property("visible").toBool());

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }
};

QTEST_MAIN(WirewatchTests)
#include "wirewatch_tests.moc"

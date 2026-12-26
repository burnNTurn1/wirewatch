#include "captureworker.h"

#include "packetparser.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>

#include <pcap/pcap.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

volatile sig_atomic_t gStopRequested = 0;

void handleSignal(int) {
    gStopRequested = 1;
}

void writeJsonLine(FILE *stream, const QJsonObject &obj) {
    const QByteArray bytes = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    std::fwrite(bytes.constData(), 1, static_cast<size_t>(bytes.size()), stream);
    std::fputc('\n', stream);
    std::fflush(stream);
}

QString readTrimmed(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(f.readAll()).trimmed();
}

struct DispatchContext {
    int linkType = 0;
    qint64 packets = 0;
    pcap_dumper_t *dumper = nullptr;
};

void onPcapPacket(u_char *user, const struct pcap_pkthdr *header, const u_char *bytes) {
    auto *ctx = reinterpret_cast<DispatchContext *>(user);
    if (ctx->dumper)
        pcap_dump(reinterpret_cast<u_char *>(ctx->dumper), header, bytes);
    const qint64 tsMs = static_cast<qint64>(header->ts.tv_sec) * 1000
        + static_cast<qint64>(header->ts.tv_usec) / 1000;
    PacketSummary summary;
    if (!PacketParser::parse(ctx->linkType, bytes, header->caplen, header->len, tsMs, &summary))
        return;
    ctx->packets += 1;
    QJsonObject msg = summary.toJson();
    msg.insert(QStringLiteral("type"), QStringLiteral("pkt"));
    const QByteArray line = QJsonDocument(msg).toJson(QJsonDocument::Compact);
    std::fwrite(line.constData(), 1, static_cast<size_t>(line.size()), stdout);
    std::fputc('\n', stdout);
}

void fixDumpOwnership(const QByteArray &dumpPath) {
    ::chmod(dumpPath.constData(), 0600);
    // When launched via pkexec, hand ownership of the recorded .pcap back to the desktop user.
    const char *uidEnv = std::getenv("PKEXEC_UID");
    if (!uidEnv || !*uidEnv)
        return;
    char *end = nullptr;
    const unsigned long uid = std::strtoul(uidEnv, &end, 10);
    if (!end || *end != '\0')
        return;
    gid_t gid = static_cast<gid_t>(uid);
    if (struct passwd *pw = ::getpwuid(static_cast<uid_t>(uid)))
        gid = pw->pw_gid;
    if (::chown(dumpPath.constData(), static_cast<uid_t>(uid), gid) != 0) {
        // Non-fatal: file still exists in the user's private temp directory.
    }
}

int interfaceRank(const NetInterfaceInfo &info) {
    if (info.up && (info.kind == QStringLiteral("ethernet") || info.kind == QStringLiteral("wifi")))
        return 0;
    if (info.up && info.kind != QStringLiteral("loopback"))
        return 1;
    if (info.kind == QStringLiteral("ethernet") || info.kind == QStringLiteral("wifi"))
        return 2;
    if (info.kind != QStringLiteral("loopback"))
        return 3;
    return 4;
}

} // namespace

QList<NetInterfaceInfo> CaptureWorker::listInterfaces() {
    QList<NetInterfaceInfo> result;
    const QDir netDir(QStringLiteral("/sys/class/net"));
    for (const QString &name : netDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        const QString base = netDir.filePath(name);
        NetInterfaceInfo info;
        info.name = name;
        const QString oper = readTrimmed(base + QStringLiteral("/operstate"));
        const QString typeStr = readTrimmed(base + QStringLiteral("/type"));
        const QString uevent = readTrimmed(base + QStringLiteral("/uevent"));

        if (name == QStringLiteral("lo") || typeStr == QStringLiteral("772")) {
            info.kind = QStringLiteral("loopback");
            info.up = (oper != QStringLiteral("down"));
        } else if (QFileInfo::exists(base + QStringLiteral("/wireless"))
                   || uevent.contains(QStringLiteral("DEVTYPE=wlan"))) {
            info.kind = QStringLiteral("wifi");
            info.up = (oper == QStringLiteral("up"));
        } else if (QFileInfo::exists(base + QStringLiteral("/device"))) {
            info.kind = QStringLiteral("ethernet");
            info.up = (oper == QStringLiteral("up"));
        } else {
            info.kind = QStringLiteral("virtual");
            info.up = (oper == QStringLiteral("up") || oper == QStringLiteral("unknown"));
        }
        result.append(info);
    }

    std::sort(result.begin(), result.end(), [](const NetInterfaceInfo &a, const NetInterfaceInfo &b) {
        const int ra = interfaceRank(a);
        const int rb = interfaceRank(b);
        if (ra != rb)
            return ra < rb;
        return a.name < b.name;
    });
    return result;
}

int CaptureWorker::runCapture(const QString &interfaceName, int durationSeconds,
                              const QString &pcapFile, const QString &dumpPcapPath) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t *handle = nullptr;

    if (!pcapFile.isEmpty()) {
        handle = pcap_open_offline(pcapFile.toLocal8Bit().constData(), errbuf);
        if (!handle) {
            writeJsonLine(stderr, {
                {QStringLiteral("error"), QStringLiteral("open_failed")},
                {QStringLiteral("message"), QString::fromLocal8Bit(errbuf)},
            });
            return 1;
        }
        DispatchContext ctx;
        ctx.linkType = pcap_datalink(handle);
        writeJsonLine(stdout, {
            {QStringLiteral("type"), QStringLiteral("started")},
            {QStringLiteral("mode"), QStringLiteral("offline")},
            {QStringLiteral("source"), pcapFile},
        });
        const int loopRc = pcap_loop(handle, -1, onPcapPacket, reinterpret_cast<u_char *>(&ctx));
        std::fflush(stdout);
        if (loopRc == -1) {
            writeJsonLine(stderr, {
                {QStringLiteral("error"), QStringLiteral("capture_failed")},
                {QStringLiteral("message"), QString::fromLocal8Bit(pcap_geterr(handle))},
            });
            pcap_close(handle);
            return 1;
        }
        pcap_close(handle);
        writeJsonLine(stdout, {
            {QStringLiteral("type"), QStringLiteral("done")},
            {QStringLiteral("packets"), ctx.packets},
        });
        return 0;
    }

    if (interfaceName.isEmpty()) {
        writeJsonLine(stderr, {
            {QStringLiteral("error"), QStringLiteral("invalid_interface")},
            {QStringLiteral("message"), QStringLiteral("No network interface specified.")},
        });
        return 1;
    }

    handle = pcap_create(interfaceName.toLocal8Bit().constData(), errbuf);
    if (!handle) {
        writeJsonLine(stderr, {
            {QStringLiteral("error"), QStringLiteral("capture_failed")},
            {QStringLiteral("message"), QString::fromLocal8Bit(errbuf)},
        });
        return 1;
    }

    // 512 bytes captures Ethernet/VLAN + IPv4/IPv6 + TCP/UDP + full TLS ClientHello SNI,
    // mDNS service announcements, DHCP hostname/vendor options, and DNS queries.
    if (pcap_set_snaplen(handle, 512) != 0
        || pcap_set_promisc(handle, 0) != 0
        || pcap_set_timeout(handle, 100) != 0
        || pcap_set_immediate_mode(handle, 1) != 0) {
        writeJsonLine(stderr, {
            {QStringLiteral("error"), QStringLiteral("capture_failed")},
            {QStringLiteral("message"), QStringLiteral("Failed to configure libpcap capture handle.")},
        });
        pcap_close(handle);
        return 1;
    }

    const int status = pcap_activate(handle);
    if (status < 0) {
        const QString msg = QString::fromLocal8Bit(pcap_geterr(handle));
        pcap_close(handle);
        if (status == PCAP_ERROR_PERM_DENIED || status == PCAP_ERROR_PROMISC_PERM_DENIED) {
            writeJsonLine(stderr, {
                {QStringLiteral("error"), QStringLiteral("permission_denied")},
                {QStringLiteral("message"), msg},
            });
            return ExitPermissionDenied;
        }
        writeJsonLine(stderr, {
            {QStringLiteral("error"), QStringLiteral("capture_failed")},
            {QStringLiteral("message"), msg},
        });
        return 1;
    }

    if (pcap_setnonblock(handle, 1, errbuf) < 0) {
        writeJsonLine(stderr, {
            {QStringLiteral("error"), QStringLiteral("capture_failed")},
            {QStringLiteral("message"), QString::fromLocal8Bit(errbuf)},
        });
        pcap_close(handle);
        return 1;
    }

    DispatchContext ctx;
    ctx.linkType = pcap_datalink(handle);

    QByteArray dumpPathBytes;
    if (!dumpPcapPath.isEmpty()) {
        dumpPathBytes = dumpPcapPath.toLocal8Bit();
        ctx.dumper = pcap_dump_open(handle, dumpPathBytes.constData());
        if (!ctx.dumper) {
            writeJsonLine(stderr, {
                {QStringLiteral("error"), QStringLiteral("capture_failed")},
                {QStringLiteral("message"), QStringLiteral("Could not open .pcap dump file: ")
                    + QString::fromLocal8Bit(pcap_geterr(handle))},
            });
            pcap_close(handle);
            return 1;
        }
        fixDumpOwnership(dumpPathBytes);
    }

    gStopRequested = 0;
    signal(SIGINT, handleSignal);
    signal(SIGTERM, handleSignal);

    const int pcapFd = pcap_get_selectable_fd(handle);

    writeJsonLine(stdout, {
        {QStringLiteral("type"), QStringLiteral("started")},
        {QStringLiteral("mode"), QStringLiteral("live")},
        {QStringLiteral("interface"), interfaceName},
        {QStringLiteral("dump"), dumpPcapPath},
    });

    const auto startTime = std::chrono::steady_clock::now();
    const bool hasDeadline = durationSeconds > 0;

    while (!gStopRequested) {
        int timeoutMs = 500;
        if (hasDeadline) {
            const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - startTime).count();
            const qint64 remainingMs = static_cast<qint64>(durationSeconds) * 1000 - elapsedMs;
            if (remainingMs <= 0)
                break;
            timeoutMs = static_cast<int>(std::min<qint64>(remainingMs, 500));
        }

        struct pollfd fds[2];
        int nfds = 0;
        if (pcapFd >= 0) {
            fds[nfds].fd = pcapFd;
            fds[nfds].events = POLLIN;
            fds[nfds].revents = 0;
            ++nfds;
        }
        const int stdinIdx = nfds;
        fds[nfds].fd = STDIN_FILENO;
        fds[nfds].events = POLLIN | POLLHUP | POLLERR;
        fds[nfds].revents = 0;
        ++nfds;

        const int ready = ::poll(fds, static_cast<nfds_t>(nfds), timeoutMs);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (fds[stdinIdx].revents & (POLLHUP | POLLERR | POLLNVAL))
            break;
        if (fds[stdinIdx].revents & POLLIN) {
            char buf[64];
            const ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf) - 1);
            if (n <= 0)
                break;
            buf[n] = '\0';
            if (std::strstr(buf, "stop") != nullptr)
                break;
        }

        if (pcapFd < 0 || (fds[0].revents & POLLIN)) {
            const int dispatched = pcap_dispatch(handle, 64, onPcapPacket, reinterpret_cast<u_char *>(&ctx));
            if (dispatched > 0) {
                std::fflush(stdout);
                if (ctx.dumper)
                    pcap_dump_flush(ctx.dumper);
            } else if (dispatched == -1) {
                writeJsonLine(stderr, {
                    {QStringLiteral("error"), QStringLiteral("capture_failed")},
                    {QStringLiteral("message"), QString::fromLocal8Bit(pcap_geterr(handle))},
                });
                if (ctx.dumper)
                    pcap_dump_close(ctx.dumper);
                pcap_close(handle);
                return 1;
            } else if (dispatched == -2) {
                break;
            }
        }
    }

    if (ctx.dumper) {
        pcap_dump_flush(ctx.dumper);
        pcap_dump_close(ctx.dumper);
        if (!dumpPathBytes.isEmpty())
            fixDumpOwnership(dumpPathBytes);
    }

    struct pcap_stat stats {};
    qint64 dropped = 0;
    if (pcap_stats(handle, &stats) == 0)
        dropped = static_cast<qint64>(stats.ps_drop + stats.ps_ifdrop);

    pcap_close(handle);
    writeJsonLine(stdout, {
        {QStringLiteral("type"), QStringLiteral("done")},
        {QStringLiteral("packets"), ctx.packets},
        {QStringLiteral("dropped"), dropped},
    });
    return 0;
}

bool CaptureWorker::analyzePcapFile(const QString &pcapFile, AnomalyEngine *engine, QString *errorOut) {
    if (!engine)
        return false;
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t *handle = pcap_open_offline(pcapFile.toLocal8Bit().constData(), errbuf);
    if (!handle) {
        if (errorOut)
            *errorOut = QString::fromLocal8Bit(errbuf);
        return false;
    }

    const int linkType = pcap_datalink(handle);
    engine->reset(QFileInfo(pcapFile).fileName(), 0);

    struct pcap_pkthdr *header = nullptr;
    const u_char *bytes = nullptr;
    int rc = 0;
    while ((rc = pcap_next_ex(handle, &header, &bytes)) == 1) {
        const qint64 tsMs = static_cast<qint64>(header->ts.tv_sec) * 1000
            + static_cast<qint64>(header->ts.tv_usec) / 1000;
        PacketSummary summary;
        if (PacketParser::parse(linkType, bytes, header->caplen, header->len, tsMs, &summary))
            engine->ingest(summary);
    }

    if (rc == -1) {
        if (errorOut)
            *errorOut = QString::fromLocal8Bit(pcap_geterr(handle));
        pcap_close(handle);
        return false;
    }

    pcap_close(handle);
    return true;
}

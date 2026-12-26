#pragma once

#include "anomalyengine.h"

#include <QList>
#include <QString>

struct NetInterfaceInfo {
    QString name;
    QString kind; // wifi, ethernet, loopback, virtual
    bool up = false;
};

class CaptureWorker {
public:
    static constexpr int ExitPermissionDenied = 13;

    // Reads available network interfaces from /sys/class/net without elevated privileges.
    static QList<NetInterfaceInfo> listInterfaces();

    // Runs headless libpcap capture (or offline .pcap replay) and streams NDJSON
    // packet summaries to stdout. When dumpPcapPath is non-empty in live mode,
    // also records raw captured frames to a standard .pcap file for later review.
    static int runCapture(const QString &interfaceName, int durationSeconds,
                          const QString &pcapFile = {}, const QString &dumpPcapPath = {});

    // Reads an offline .pcap file directly into an AnomalyEngine without spawning a helper.
    static bool analyzePcapFile(const QString &pcapFile, AnomalyEngine *engine, QString *errorOut = nullptr);
};

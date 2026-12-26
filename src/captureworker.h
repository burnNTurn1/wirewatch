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
    // packet summaries to stdout. Exits cleanly when stdin closes or duration elapses.
    static int runCapture(const QString &interfaceName, int durationSeconds, const QString &pcapFile = {});

    // Reads an offline .pcap file directly into an AnomalyEngine without spawning a helper.
    static bool analyzePcapFile(const QString &pcapFile, AnomalyEngine *engine, QString *errorOut = nullptr);
};

#pragma once

#include <QString>
#include <QStringList>

struct TelemetryMatch {
    bool matched = false;
    QString vendor;
    QString kind; // telemetry, ads_tracking, smart_tv_acr, analytics
};

// Offline passive fingerprinting helpers: IEEE OUI vendor lookup, RFC1918/LAN
// classification, TTL OS hints, and commercial vendor telemetry/tracking matching.
class DeviceFingerprint {
public:
    static bool isPrivateOrLocalIp(const QString &ip);
    static bool isLikelyGatewayIp(const QString &ip);
    static bool isRandomizedMac(const QString &mac);
    static QString lookupOuiVendor(const QString &mac);
    static QString guessOsFromTtl(int maxTtl);
    static TelemetryMatch matchVendorTelemetryDomain(const QString &domain);
};

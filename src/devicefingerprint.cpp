#include "devicefingerprint.h"

#include <QHash>
#include <QHostAddress>

bool DeviceFingerprint::isPrivateOrLocalIp(const QString &ip) {
    if (ip.isEmpty())
        return false;
    QHostAddress addr(ip);
    if (addr.isNull())
        return false;
    if (addr.isLoopback() || addr.isLinkLocal())
        return true;
    if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
        const quint32 v = addr.toIPv4Address();
        if ((v & 0xFF000000u) == 0x0A000000u) // 10.0.0.0/8
            return true;
        if ((v & 0xFFF00000u) == 0xAC100000u) // 172.16.0.0/12
            return true;
        if ((v & 0xFFFF0000u) == 0xC0A80000u) // 192.168.0.0/16
            return true;
        if ((v & 0xFFFF0000u) == 0xA9FE0000u) // 169.254.0.0/16
            return true;
        // RFC 5737 TEST-NET-1 (192.0.2.0/24) used in synthetic offline test captures.
        if ((v & 0xFFFFFF00u) == 0xC0000200u)
            return true;
    } else if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
        const QString lower = ip.toLower();
        if (lower.startsWith(QStringLiteral("fe80:")) || lower.startsWith(QStringLiteral("fc"))
            || lower.startsWith(QStringLiteral("fd")))
            return true;
    }
    return false;
}

bool DeviceFingerprint::isLikelyGatewayIp(const QString &ip) {
    if (!isPrivateOrLocalIp(ip))
        return false;
    return ip.endsWith(QStringLiteral(".1")) || ip.endsWith(QStringLiteral(".254"));
}

bool DeviceFingerprint::isRandomizedMac(const QString &mac) {
    if (mac.size() < 2)
        return false;
    bool ok = false;
    const int firstByte = mac.left(2).toInt(&ok, 16);
    if (!ok)
        return false;
    // Bit 1 (0x02) = locally administered address; Bit 0 (0x01) = multicast.
    return (firstByte & 0x02) != 0 && (firstByte & 0x01) == 0;
}

QString DeviceFingerprint::lookupOuiVendor(const QString &mac) {
    if (mac.size() < 8)
        return {};
    const QString prefix = mac.left(8).toLower();
    if (prefix == QStringLiteral("ff:ff:ff") || prefix == QStringLiteral("00:00:00"))
        return {};

    static const QHash<QString, QString> oui = {
        // Apple
        {QStringLiteral("ac:de:48"), QStringLiteral("Apple")},
        {QStringLiteral("00:90:4c"), QStringLiteral("Apple / Broadcom")},
        {QStringLiteral("28:cf:e9"), QStringLiteral("Apple")},
        {QStringLiteral("3c:15:c2"), QStringLiteral("Apple")},
        {QStringLiteral("a4:83:e7"), QStringLiteral("Apple")},
        {QStringLiteral("f0:18:98"), QStringLiteral("Apple")},
        {QStringLiteral("dc:a9:04"), QStringLiteral("Apple")},
        {QStringLiteral("b8:c7:5d"), QStringLiteral("Apple")},
        {QStringLiteral("14:7d:da"), QStringLiteral("Apple")},
        // Raspberry Pi & IoT / Espressif
        {QStringLiteral("b8:27:eb"), QStringLiteral("Raspberry Pi")},
        {QStringLiteral("dc:a6:32"), QStringLiteral("Raspberry Pi")},
        {QStringLiteral("e4:5f:01"), QStringLiteral("Raspberry Pi")},
        {QStringLiteral("2c:cf:67"), QStringLiteral("Raspberry Pi")},
        {QStringLiteral("24:6f:28"), QStringLiteral("Espressif (IoT)")},
        {QStringLiteral("30:ae:a4"), QStringLiteral("Espressif (IoT)")},
        {QStringLiteral("7c:df:a1"), QStringLiteral("Espressif (IoT)")},
        {QStringLiteral("84:cc:a8"), QStringLiteral("Espressif (IoT)")},
        {QStringLiteral("a4:cf:12"), QStringLiteral("Espressif (IoT)")},
        // Smart TV / Streaming / Audio
        {QStringLiteral("b0:a7:37"), QStringLiteral("Roku")},
        {QStringLiteral("d8:31:34"), QStringLiteral("Roku")},
        {QStringLiteral("ac:3a:7a"), QStringLiteral("Roku")},
        {QStringLiteral("00:0e:58"), QStringLiteral("Sonos")},
        {QStringLiteral("5c:aa:fd"), QStringLiteral("Sonos")},
        {QStringLiteral("94:9f:3e"), QStringLiteral("Sonos")},
        {QStringLiteral("b8:e9:37"), QStringLiteral("Sonos")},
        {QStringLiteral("f4:f5:d8"), QStringLiteral("Google / Nest")},
        {QStringLiteral("54:60:09"), QStringLiteral("Google / Nest")},
        {QStringLiteral("18:b4:30"), QStringLiteral("Google / Nest")},
        {QStringLiteral("44:65:0d"), QStringLiteral("Amazon")},
        {QStringLiteral("fc:65:de"), QStringLiteral("Amazon")},
        {QStringLiteral("74:c2:46"), QStringLiteral("Amazon")},
        {QStringLiteral("00:17:88"), QStringLiteral("Philips Hue")},
        // Samsung / LG / Sony / Nintendo
        {QStringLiteral("38:01:95"), QStringLiteral("Samsung")},
        {QStringLiteral("c0:bd:d1"), QStringLiteral("Samsung")},
        {QStringLiteral("8c:79:f5"), QStringLiteral("Samsung")},
        {QStringLiteral("a8:23:fe"), QStringLiteral("LG Electronics")},
        {QStringLiteral("58:fd:b1"), QStringLiteral("LG Electronics")},
        {QStringLiteral("7c:bb:8a"), QStringLiteral("Nintendo")},
        {QStringLiteral("98:b6:e9"), QStringLiteral("Nintendo")},
        {QStringLiteral("00:04:1f"), QStringLiteral("Sony")},
        // Networking / Routers / NAS / PC
        {QStringLiteral("04:18:d6"), QStringLiteral("Ubiquiti")},
        {QStringLiteral("74:83:c2"), QStringLiteral("Ubiquiti")},
        {QStringLiteral("fc:ec:da"), QStringLiteral("Ubiquiti")},
        {QStringLiteral("18:e8:29"), QStringLiteral("Ubiquiti")},
        {QStringLiteral("50:c7:bf"), QStringLiteral("TP-Link")},
        {QStringLiteral("c0:25:e9"), QStringLiteral("TP-Link")},
        {QStringLiteral("20:e5:2a"), QStringLiteral("Netgear")},
        {QStringLiteral("a0:40:a0"), QStringLiteral("Netgear")},
        {QStringLiteral("00:11:32"), QStringLiteral("Synology")},
        {QStringLiteral("00:1b:21"), QStringLiteral("Intel")},
        {QStringLiteral("3c:a9:f4"), QStringLiteral("Intel")},
        {QStringLiteral("8c:8d:28"), QStringLiteral("Intel")},
        {QStringLiteral("00:50:56"), QStringLiteral("VMware")},
        {QStringLiteral("52:54:00"), QStringLiteral("QEMU / KVM")},
    };

    const auto it = oui.constFind(prefix);
    if (it != oui.constEnd())
        return it.value();
    if (isRandomizedMac(mac))
        return QStringLiteral("Private / Randomized MAC");
    return {};
}

QString DeviceFingerprint::guessOsFromTtl(int maxTtl) {
    if (maxTtl <= 0)
        return {};
    if (maxTtl <= 64)
        return QStringLiteral("Linux / macOS / iOS / Android (TTL %1)").arg(maxTtl);
    if (maxTtl <= 128)
        return QStringLiteral("Windows (TTL %1)").arg(maxTtl);
    return QStringLiteral("Network appliance / Router (TTL %1)").arg(maxTtl);
}

TelemetryMatch DeviceFingerprint::matchVendorTelemetryDomain(const QString &rawDomain) {
    const QString d = rawDomain.trimmed().toLower();
    if (d.isEmpty())
        return {};

    struct Rule {
        const char *needle;
        const char *vendor;
        const char *kind;
    };
    static constexpr Rule kRules[] = {
        // Smart TV ACR & streaming telemetry
        {"logs.roku.com", "Roku", "smart_tv_acr"},
        {"scribe.logs.roku.com", "Roku", "smart_tv_acr"},
        {"cooper.logs.roku.com", "Roku", "smart_tv_acr"},
        {"ravm.tv", "Roku", "smart_tv_acr"},
        {"samba.tv", "Samba TV (ACR)", "smart_tv_acr"},
        {"samsungcloudsolution.com", "Samsung", "smart_tv_acr"},
        {"samsungacr.com", "Samsung (ACR)", "smart_tv_acr"},
        {"samsungelectronics.com", "Samsung", "telemetry"},
        {"lgsmartad.com", "LG", "smart_tv_acr"},
        {"lgtvsdp.com", "LG", "smart_tv_acr"},
        {"infolink.pavv.co.kr", "Samsung", "smart_tv_acr"},
        {"viziotv.com", "Vizio (ACR)", "smart_tv_acr"},
        {"inscape.tv", "Vizio / Inscape (ACR)", "smart_tv_acr"},
        // OS & commercial platform telemetry
        {"events.data.microsoft.com", "Microsoft", "telemetry"},
        {"vortex.data.microsoft.com", "Microsoft", "telemetry"},
        {"watson.telemetry.microsoft.com", "Microsoft", "telemetry"},
        {"settings-win.data.microsoft.com", "Microsoft", "telemetry"},
        {"metrics.icloud.com", "Apple", "telemetry"},
        {"xp.apple.com", "Apple", "telemetry"},
        {"device-metrics-us.amazon.com", "Amazon", "telemetry"},
        {"device-metrics-us-2.amazon.com", "Amazon", "telemetry"},
        {"mads.amazon.com", "Amazon", "ads_tracking"},
        {"fireoscaptiveportal", "Amazon", "telemetry"},
        // Commercial ad-tracking & analytics SDKs
        {"app-measurement.com", "Google / Firebase", "analytics"},
        {"google-analytics.com", "Google", "analytics"},
        {"doubleclick.net", "Google Ads", "ads_tracking"},
        {"googlesyndication.com", "Google Ads", "ads_tracking"},
        {"adservice.google.com", "Google Ads", "ads_tracking"},
        {"graph.facebook.com", "Meta", "ads_tracking"},
        {"pixel.facebook.com", "Meta", "ads_tracking"},
        {"graph.instagram.com", "Meta", "ads_tracking"},
        {"scorecardresearch.com", "Comscore", "ads_tracking"},
        {"mixpanel.com", "Mixpanel", "analytics"},
        {"segment.io", "Segment", "analytics"},
        {"segment.com", "Segment", "analytics"},
        {"amplitude.com", "Amplitude", "analytics"},
        {"appsflyer.com", "AppsFlyer", "ads_tracking"},
        {"adjust.com", "Adjust", "ads_tracking"},
        {"branch.io", "Branch", "ads_tracking"},
        {"byteoversea.com", "ByteDance", "telemetry"},
        {"log-va.tiktokv.com", "TikTok", "telemetry"},
        {"crashlytics.com", "Crashlytics", "analytics"},
        {"sentry.io", "Sentry", "analytics"},
        {"data.flurry.com", "Flurry", "ads_tracking"},
        {"demdex.net", "Adobe Audience", "ads_tracking"},
        {"omtrdc.net", "Adobe Analytics", "analytics"},
        {"criteo.com", "Criteo", "ads_tracking"},
        {"taboola.com", "Taboola", "ads_tracking"},
        {"outbrain.com", "Outbrain", "ads_tracking"},
        {"tuyaus.com", "Tuya (IoT Cloud)", "telemetry"},
        {"tuyaeu.com", "Tuya (IoT Cloud)", "telemetry"},
    };

    for (const Rule &r : kRules) {
        const QString needle = QString::fromLatin1(r.needle);
        if (d == needle || d.endsWith(QChar('.') + needle) || d.contains(needle))
            return TelemetryMatch{true, QString::fromLatin1(r.vendor), QString::fromLatin1(r.kind)};
    }

    // Generic subdomain indicators for commercial telemetry/metrics/beacon endpoints.
    static const QStringList kTelemetryPrefixes = {
        QStringLiteral("telemetry."), QStringLiteral("metrics."), QStringLiteral("analytics."),
        QStringLiteral("tracker."), QStringLiteral("tracking."), QStringLiteral("beacon."),
        QStringLiteral("ads."), QStringLiteral("adserver."), QStringLiteral("diag."),
        QStringLiteral("diagnostics."), QStringLiteral("collector."),
    };
    for (const QString &prefix : kTelemetryPrefixes) {
        if (d.startsWith(prefix) || d.contains(QChar('.') + prefix)) {
            const QStringList parts = d.split(QChar('.'), Qt::SkipEmptyParts);
            const QString vendor = parts.size() >= 2 ? parts[parts.size() - 2] : d;
            return TelemetryMatch{true, vendor, QStringLiteral("telemetry")};
        }
    }
    return {};
}

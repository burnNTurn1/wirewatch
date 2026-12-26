// wirewatch — local packet-level network anomaly monitor with optional local Ollama review.

#include <QCoreApplication>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QJsonDocument>
#include <QKeySequence>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTimer>
#include <QUrl>

#include "anomalyengine.h"
#include "backend.h"
#include "captureworker.h"
#include "theme.h"
#include "translator.h"

#include <cstdio>
#include <cstring>

namespace {

void printUsage() {
    std::fprintf(stdout,
        "wirewatch 0.1.0 — local packet-level network traffic anomaly monitor\n\n"
        "Usage:\n"
        "  wirewatch [file.pcap]                                  Launch the desktop app\n"
        "  wirewatch capture --interface <if> [--duration <sec>]  Stream NDJSON packet summaries\n"
        "  wirewatch analyze <file.pcap> [--json]                 Analyze an offline .pcap file\n"
        "  wirewatch --help | --version                           Show help or version\n");
}

int runCliIfRequested(int argc, char *argv[]) {
    if (argc < 2)
        return -1;

    const char *cmd = argv[1];
    if (std::strcmp(cmd, "--help") == 0 || std::strcmp(cmd, "-h") == 0) {
        printUsage();
        return 0;
    }
    if (std::strcmp(cmd, "--version") == 0 || std::strcmp(cmd, "-v") == 0) {
        std::fprintf(stdout, "wirewatch 0.1.0\n");
        return 0;
    }

    if (std::strcmp(cmd, "capture") == 0) {
        QString iface;
        QString pcapFile;
        QString dumpFile;
        int duration = 0;
        for (int i = 2; i < argc; ++i) {
            if (std::strcmp(argv[i], "--interface") == 0 && i + 1 < argc)
                iface = QString::fromLocal8Bit(argv[++i]);
            else if (std::strcmp(argv[i], "--duration") == 0 && i + 1 < argc)
                duration = QString::fromLocal8Bit(argv[++i]).toInt();
            else if (std::strcmp(argv[i], "--pcap") == 0 && i + 1 < argc)
                pcapFile = QString::fromLocal8Bit(argv[++i]);
            else if (std::strcmp(argv[i], "--dump") == 0 && i + 1 < argc)
                dumpFile = QString::fromLocal8Bit(argv[++i]);
        }
        return CaptureWorker::runCapture(iface, duration, pcapFile, dumpFile);
    }

    if (std::strcmp(cmd, "analyze") == 0) {
        QString pcapFile;
        bool jsonOutput = false;
        for (int i = 2; i < argc; ++i) {
            if (std::strcmp(argv[i], "--json") == 0)
                jsonOutput = true;
            else if (pcapFile.isEmpty())
                pcapFile = QString::fromLocal8Bit(argv[i]);
        }
        if (pcapFile.isEmpty()) {
            std::fprintf(stderr, "wirewatch analyze: missing <file.pcap>\n");
            return 1;
        }
        AnomalyEngine engine;
        QString err;
        if (!CaptureWorker::analyzePcapFile(pcapFile, &engine, &err)) {
            std::fprintf(stderr, "wirewatch analyze: %s\n", qPrintable(err));
            return 1;
        }
        const QJsonObject digest = engine.buildSessionDigest();
        if (jsonOutput) {
            const QByteArray out = QJsonDocument(digest).toJson(QJsonDocument::Indented);
            std::fwrite(out.constData(), 1, static_cast<size_t>(out.size()), stdout);
        } else {
            std::fprintf(stdout, "Source: %s\nPackets: %lld (%lld bytes)\nAnomalies: %d (high: %d, medium: %d, low: %d)\n",
                         qPrintable(QFileInfo(pcapFile).fileName()),
                         static_cast<long long>(engine.totalPackets()),
                         static_cast<long long>(engine.totalBytes()),
                         engine.activeAnomalyCount(),
                         engine.countBySeverity(QStringLiteral("high")),
                         engine.countBySeverity(QStringLiteral("medium")),
                         engine.countBySeverity(QStringLiteral("low")));
            for (const AnomalyRecord &rec : engine.anomalies()) {
                std::fprintf(stdout, "  [%s] %s — %s (%d hits)\n",
                             qPrintable(rec.severity.toUpper()),
                             qPrintable(rec.title),
                             qPrintable(rec.detail),
                             rec.hitCount);
            }
        }
        return 0;
    }

    return -1;
}

} // namespace

int main(int argc, char *argv[]) {
    // Handle headless commands before QGuiApplication requires a display.
    const int cliExit = runCliIfRequested(argc, argv);
    if (cliExit >= 0)
        return cliExit;

    QGuiApplication app(argc, argv);
    app.setApplicationName("wirewatch");
    app.setApplicationVersion("0.1.0");

    // Matches the window to wirewatch.desktop, so the compositor (Wayland app_id)
    // and the launcher pick up the installed icon. The compiled-in copy covers
    // a run from build/, and needs qt6-svg's icon engine.
    app.setDesktopFileName("wirewatch");
    app.setWindowIcon(QIcon::fromTheme("wirewatch", QIcon(":/wirewatch.svg")));

    QQuickStyle::setStyle("Material");

    // Installed before anything is translated, and every qsTr() binding is
    // re-evaluated when the Omarchy language changes.
    Translator translator;
    app.installTranslator(&translator);

    Theme theme;
    Backend backend;

    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    // Optional offline .pcap path passed on the command line (or from a file manager).
    if (argc >= 2 && argv[1][0] != '-') {
        const QString filePath = QString::fromLocal8Bit(argv[1]);
        if (QFileInfo::exists(filePath))
            backend.loadPcapFile(filePath);
    }

    // `omarchy agent look app` runs the app offscreen with these set, to see
    // the window without a display: size it to OMARCHY_LOOK_SIZE when given,
    // press the keys in OMARCHY_LOOK_KEYS through the window's Shortcuts,
    // save it once it has settled, and quit.
    if (const QString shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT"); !shot.isEmpty()) {
        const QStringList size = qEnvironmentVariable("OMARCHY_LOOK_SIZE").split('x');
        if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()); window && size.size() == 2)
            window->resize(size[0].toInt(), size[1].toInt());
        const QStringList keys = qEnvironmentVariable("OMARCHY_LOOK_KEYS").split(' ', Qt::SkipEmptyParts);
        for (int i = 0; i < keys.size(); ++i) {
            QTimer::singleShot(800 + i * 300, &app, [&engine, key = QKeySequence(keys[i])] {
                for (QObject *shortcut : engine.rootObjects().constFirst()->findChildren<QObject *>()) {
                    if (qstrcmp(shortcut->metaObject()->className(), "QQuickShortcut") == 0
                        && shortcut->property("enabled").toBool()
                        && QKeySequence(shortcut->property("sequence").toString()) == key) {
                        QMetaObject::invokeMethod(shortcut, "activated");
                        break;
                    }
                }
            });
        }
        const int delay = qEnvironmentVariableIsSet("OMARCHY_LOOK_DELAY_MS") ? qEnvironmentVariableIntValue("OMARCHY_LOOK_DELAY_MS") : 1500;
        QTimer::singleShot(800 + keys.size() * 300 + delay, &app, [&engine, shot] {
            if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()))
                window->grabWindow().save(shot);
            QCoreApplication::quit();
        });
    }

    return app.exec();
}

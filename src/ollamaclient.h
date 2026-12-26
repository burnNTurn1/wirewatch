#pragma once

#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <QVariantList>

struct OllamaAnomalyVerdict {
    QString id;
    QString verdict; // benign, suspicious, malicious
    QString reason;
    QString recommendation;
};

struct OllamaDiscoveredAnomaly {
    QString title;
    QString category;       // intrusion, privacy
    QString severity;       // high, medium, low
    QString verdict;        // suspicious, malicious
    QString srcIp;
    QString dstIp;
    QString protocol;
    int dstPort = 0;
    QString reason;
    QString recommendation;
};

struct OllamaDeviceGuess {
    QString ip;
    QString deviceType;
    QString category;       // router, computer, phone, tv, iot, printer, server, unknown
    QString confidence;     // high, medium, low
    QString reasoning;
    QString dataRisk;       // normal, chatty_vendor, suspicious
};

struct OllamaReview {
    QString model;
    QString overallVerdict; // normal, suspicious, high_risk
    QString confidence;     // low, medium, high
    QString summary;
    QList<OllamaAnomalyVerdict> anomalyReviews;
    QList<OllamaDiscoveredAnomaly> discoveredAnomalies;
    QList<OllamaDeviceGuess> deviceGuesses;
};

// Strictly local-only Ollama HTTP client. Refuses any non-loopback endpoint
// so recorded network activity never leaves the user's machine.
class OllamaClient : public QObject {
    Q_OBJECT

public:
    explicit OllamaClient(const QUrl &baseUrl = QUrl(QStringLiteral("http://127.0.0.1:11434")),
                          QObject *parent = nullptr);

    QUrl baseUrl() const { return m_baseUrl; }
    static bool isLocalEndpoint(const QUrl &url);

    void refreshModels();
    void analyzeSession(const QString &model, const QJsonObject &sessionDigest);
    void cancel();
    bool isBusy() const { return !m_analysisReply.isNull(); }

    static bool parseReviewJson(const QString &content, const QString &model, OllamaReview *out, QString *errorOut);

signals:
    void modelsRefreshed(bool available, const QStringList &models, const QString &error);
    void analysisProgress(int tokensGenerated);
    void analysisFinished(const OllamaReview &review);
    void analysisFailed(const QString &error);

private:
    void processStreamBuffer();

    QUrl m_baseUrl;
    QNetworkAccessManager m_nam;
    QPointer<QNetworkReply> m_tagsReply;
    QPointer<QNetworkReply> m_analysisReply;
    QByteArray m_streamBuffer;
    QString m_streamContent;
    QString m_streamError;
    int m_streamTokens = 0;
};

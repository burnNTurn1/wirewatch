#pragma once

#include "anomalyengine.h"
#include "captureworker.h"
#include "filepicker.h"
#include "ollamaclient.h"

#include <QElapsedTimer>
#include <QObject>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QTimer>
#include <QUrl>
#include <QVariantList>
#include <QVariantMap>

#include <memory>

class Backend : public QObject {
    Q_OBJECT

    Q_PROPERTY(QVariantList interfaces READ interfaces NOTIFY interfacesChanged)
    Q_PROPERTY(int selectedInterfaceIndex READ selectedInterfaceIndex NOTIFY configChanged)
    Q_PROPERTY(QString selectedInterfaceName READ selectedInterfaceName NOTIFY configChanged)
    Q_PROPERTY(QVariantList durationPresets READ durationPresets CONSTANT)
    Q_PROPERTY(int selectedDurationIndex READ selectedDurationIndex NOTIFY configChanged)
    Q_PROPERTY(int plannedDurationSeconds READ plannedDurationSeconds NOTIFY configChanged)

    Q_PROPERTY(QString state READ state NOTIFY stateChanged)
    Q_PROPERTY(bool scanning READ scanning NOTIFY stateChanged)
    Q_PROPERTY(bool hasSessionData READ hasSessionData NOTIFY statsChanged)
    Q_PROPERTY(bool hasRecordedPcap READ hasRecordedPcap NOTIFY stateChanged)
    Q_PROPERTY(int elapsedSeconds READ elapsedSeconds NOTIFY timerChanged)
    Q_PROPERTY(int remainingSeconds READ remainingSeconds NOTIFY timerChanged)
    Q_PROPERTY(double progress READ progress NOTIFY timerChanged)
    Q_PROPERTY(QString errorCode READ errorCode NOTIFY stateChanged)
    Q_PROPERTY(QString errorDetail READ errorDetail NOTIFY stateChanged)
    Q_PROPERTY(QString sourceLabel READ sourceLabel NOTIFY stateChanged)
    Q_PROPERTY(QString statusNoticeCode READ statusNoticeCode NOTIFY statusNoticeChanged)
    Q_PROPERTY(QString statusNoticeArg READ statusNoticeArg NOTIFY statusNoticeChanged)

    Q_PROPERTY(qint64 totalPackets READ totalPackets NOTIFY statsChanged)
    Q_PROPERTY(qint64 totalBytes READ totalBytes NOTIFY statsChanged)
    Q_PROPERTY(double currentBytesPerSec READ currentBytesPerSec NOTIFY statsChanged)
    Q_PROPERTY(double currentPacketsPerSec READ currentPacketsPerSec NOTIFY statsChanged)
    Q_PROPERTY(double peakBytesPerSec READ peakBytesPerSec NOTIFY statsChanged)
    Q_PROPERTY(double baselineBytesPerSec READ baselineBytesPerSec NOTIFY statsChanged)
    Q_PROPERTY(QVariantList protocolBreakdown READ protocolBreakdown NOTIFY statsChanged)
    Q_PROPERTY(QVariantList topTalkers READ topTalkers NOTIFY statsChanged)
    Q_PROPERTY(QVariantList topDnsQueries READ topDnsQueries NOTIFY statsChanged)
    Q_PROPERTY(int trackedFlowCount READ trackedFlowCount NOTIFY statsChanged)
    Q_PROPERTY(int uniqueDomainCount READ uniqueDomainCount NOTIFY statsChanged)
    Q_PROPERTY(int timelineBucketCount READ timelineBucketCount NOTIFY statsChanged)
    Q_PROPERTY(int discoveredDeviceCount READ discoveredDeviceCount NOTIFY statsChanged)
    Q_PROPERTY(int privacyAnomalyCount READ privacyAnomalyCount NOTIFY anomaliesChanged)
    Q_PROPERTY(QVariantList networkNodes READ networkNodes NOTIFY statsChanged)
    Q_PROPERTY(QVariantList networkEdges READ networkEdges NOTIFY statsChanged)
    Q_PROPERTY(QString selectedDeviceIp READ selectedDeviceIp NOTIFY deviceSelectionChanged)
    Q_PROPERTY(QVariantMap selectedDevice READ selectedDevice NOTIFY deviceSelectionChanged)

    Q_PROPERTY(QVariantList visibleAnomalies READ visibleAnomalies NOTIFY anomaliesChanged)
    Q_PROPERTY(int activeAnomalyCount READ activeAnomalyCount NOTIFY anomaliesChanged)
    Q_PROPERTY(int aiDiscoveredCount READ aiDiscoveredCount NOTIFY anomaliesChanged)
    Q_PROPERTY(int highCount READ highCount NOTIFY anomaliesChanged)
    Q_PROPERTY(int mediumCount READ mediumCount NOTIFY anomaliesChanged)
    Q_PROPERTY(int lowCount READ lowCount NOTIFY anomaliesChanged)
    Q_PROPERTY(QString severityFilter READ severityFilter NOTIFY anomaliesChanged)
    Q_PROPERTY(int selectedAnomalyIndex READ selectedAnomalyIndex NOTIFY selectionChanged)
    Q_PROPERTY(QVariantMap selectedAnomaly READ selectedAnomaly NOTIFY selectionChanged)
    Q_PROPERTY(bool canUndo READ canUndo NOTIFY anomaliesChanged)
    Q_PROPERTY(bool canRedo READ canRedo NOTIFY anomaliesChanged)

    Q_PROPERTY(bool ollamaAvailable READ ollamaAvailable NOTIFY aiChanged)
    Q_PROPERTY(QStringList ollamaModels READ ollamaModels NOTIFY aiChanged)
    Q_PROPERTY(QString selectedModel READ selectedModel NOTIFY aiChanged)
    Q_PROPERTY(bool autoReviewAfterScan READ autoReviewAfterScan NOTIFY aiChanged)
    Q_PROPERTY(bool aiBusy READ aiBusy NOTIFY aiChanged)
    Q_PROPERTY(int aiTokensGenerated READ aiTokensGenerated NOTIFY aiChanged)
    Q_PROPERTY(QString aiVerdict READ aiVerdict NOTIFY aiChanged)
    Q_PROPERTY(QString aiConfidence READ aiConfidence NOTIFY aiChanged)
    Q_PROPERTY(QString aiSummary READ aiSummary NOTIFY aiChanged)
    Q_PROPERTY(QVariantList aiAdditionalFindings READ aiAdditionalFindings NOTIFY aiChanged)
    Q_PROPERTY(QString aiError READ aiError NOTIFY aiChanged)
    Q_PROPERTY(QString aiModelUsed READ aiModelUsed NOTIFY aiChanged)

public:
    explicit Backend(QObject *parent = nullptr,
                     const QUrl &ollamaUrl = QUrl(QStringLiteral("http://127.0.0.1:11434")),
                     FilePicker *filePicker = nullptr,
                     bool autoProbeOllama = true);
    ~Backend() override;

    QVariantList interfaces() const;
    int selectedInterfaceIndex() const { return m_selectedInterfaceIndex; }
    QString selectedInterfaceName() const;
    QVariantList durationPresets() const;
    int selectedDurationIndex() const { return m_selectedDurationIndex; }
    int plannedDurationSeconds() const;

    QString state() const { return m_state; }
    bool scanning() const { return m_state == QStringLiteral("scanning") || m_state == QStringLiteral("authorizing"); }
    bool hasSessionData() const { return m_engine.totalPackets() > 0 || m_state == QStringLiteral("completed"); }
    bool hasRecordedPcap() const;
    int elapsedSeconds() const { return m_elapsedSeconds; }
    int remainingSeconds() const;
    double progress() const;
    QString errorCode() const { return m_errorCode; }
    QString errorDetail() const { return m_errorDetail; }
    QString sourceLabel() const { return m_sourceLabel; }
    QString statusNoticeCode() const { return m_statusNoticeCode; }
    QString statusNoticeArg() const { return m_statusNoticeArg; }

    qint64 totalPackets() const { return m_engine.totalPackets(); }
    qint64 totalBytes() const { return m_engine.totalBytes(); }
    double currentBytesPerSec() const { return m_engine.currentBytesPerSec(); }
    double currentPacketsPerSec() const { return m_engine.currentPacketsPerSec(); }
    double peakBytesPerSec() const { return m_engine.peakBytesPerSec(); }
    double baselineBytesPerSec() const { return m_engine.baselineBytesPerSec(); }
    QVariantList protocolBreakdown() const { return m_engine.protocolBreakdown(); }
    QVariantList topTalkers() const { return m_engine.topTalkers(8); }
    QVariantList topDnsQueries() const { return m_engine.topDnsQueries(8); }
    int trackedFlowCount() const { return m_engine.trackedFlowCount(); }
    int uniqueDomainCount() const { return m_engine.uniqueDomainCount(); }
    int timelineBucketCount() const { return m_engine.timelineBucketCount(); }
    int discoveredDeviceCount() const { return m_engine.discoveredDeviceCount(); }
    int privacyAnomalyCount() const { return m_engine.privacyAnomalyCount(); }
    QVariantList networkNodes() const { return m_engine.networkNodes(); }
    QVariantList networkEdges() const { return m_engine.networkEdges(); }
    QString selectedDeviceIp() const { return m_selectedDeviceIp; }
    QVariantMap selectedDevice() const;

    QVariantList visibleAnomalies() const;
    int activeAnomalyCount() const { return m_engine.activeAnomalyCount(); }
    int aiDiscoveredCount() const { return m_engine.aiDiscoveredCount(); }
    int highCount() const { return m_engine.countBySeverity(QStringLiteral("high")); }
    int mediumCount() const { return m_engine.countBySeverity(QStringLiteral("medium")); }
    int lowCount() const { return m_engine.countBySeverity(QStringLiteral("low")); }
    QString severityFilter() const { return m_severityFilter; }
    int selectedAnomalyIndex() const { return m_selectedAnomalyIndex; }
    QVariantMap selectedAnomaly() const;
    bool canUndo() const { return !m_undoStack.isEmpty(); }
    bool canRedo() const { return !m_redoStack.isEmpty(); }

    bool ollamaAvailable() const { return m_ollamaAvailable; }
    QStringList ollamaModels() const { return m_ollamaModels; }
    QString selectedModel() const { return m_selectedModel; }
    bool autoReviewAfterScan() const { return m_autoReviewAfterScan; }
    bool aiBusy() const { return m_ollama.isBusy(); }
    int aiTokensGenerated() const { return m_aiTokensGenerated; }
    QString aiVerdict() const { return m_aiVerdict; }
    QString aiConfidence() const { return m_aiConfidence; }
    QString aiSummary() const { return m_aiSummary; }
    QVariantList aiAdditionalFindings() const { return m_aiAdditionalFindings; }
    QString aiError() const { return m_aiError; }
    QString aiModelUsed() const { return m_aiModelUsed; }

    Q_INVOKABLE void refreshInterfaces();
    Q_INVOKABLE void selectInterface(int index);
    Q_INVOKABLE void selectDuration(int index);
    Q_INVOKABLE void toggleScan();
    Q_INVOKABLE void startScan();
    Q_INVOKABLE void stopScan();
    Q_INVOKABLE void clearSession();

    Q_INVOKABLE void setSeverityFilter(const QString &filter);
    Q_INVOKABLE void cycleSeverityFilter();
    Q_INVOKABLE void selectAnomaly(int index);
    Q_INVOKABLE void dismissSelected();
    Q_INVOKABLE void dismissAnomaly(const QString &id);
    Q_INVOKABLE void undo();
    Q_INVOKABLE void redo();
    Q_INVOKABLE void copySelectedAnomaly();

    Q_INVOKABLE void refreshModels();
    Q_INVOKABLE void selectModel(const QString &model);
    Q_INVOKABLE void setAutoReviewAfterScan(bool enabled);
    Q_INVOKABLE void analyzeWithLocalAi();
    Q_INVOKABLE void cancelAiReview();

    Q_INVOKABLE void openPcapDialog();
    Q_INVOKABLE bool loadPcapFile(const QString &path);
    Q_INVOKABLE void savePcapDialog();
    Q_INVOKABLE bool savePcapToFile(const QString &path, QString *errorOut = nullptr);
    Q_INVOKABLE void exportReportDialog();
    Q_INVOKABLE bool exportReportToFile(const QString &path, QString *errorOut = nullptr);
    Q_INVOKABLE void selectDevice(const QString &ip);

    // Test hooks for deterministic capture helper and privilege behavior.
    void setCaptureHelperForTest(const QString &program, bool allowPkexec);
    void ingestPacketForTest(const PacketSummary &pkt);

signals:
    void interfacesChanged();
    void configChanged();
    void stateChanged();
    void timerChanged();
    void statsChanged();
    void anomaliesChanged();
    void selectionChanged();
    void deviceSelectionChanged();
    void aiChanged();
    void statusNoticeChanged();

private:
    void launchCaptureProcess(bool elevated);
    void handleCaptureStdout();
    void handleCaptureFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void clearAiReview();
    void showNotice(const QString &code, const QString &arg = {});
    void clampSelection();
    QJsonObject buildFullReportJson() const;

    QList<NetInterfaceInfo> m_interfaces;
    int m_selectedInterfaceIndex = 0;
    int m_selectedDurationIndex = 3; // Default: 2 hours (7200s)

    QString m_state = QStringLiteral("idle");
    QString m_errorCode;
    QString m_errorDetail;
    QString m_sourceLabel;
    QString m_statusNoticeCode;
    QString m_statusNoticeArg;

    int m_elapsedSeconds = 0;
    QElapsedTimer m_scanClock;
    QTimer m_clockTimer;
    QTimer m_uiFlushTimer;
    QTimer m_noticeTimer;
    bool m_statsDirty = false;
    bool m_anomaliesDirty = false;

    AnomalyEngine m_engine;
    QString m_severityFilter = QStringLiteral("all");
    int m_selectedAnomalyIndex = -1;
    QStringList m_undoStack;
    QStringList m_redoStack;

    std::unique_ptr<QProcess> m_captureProcess;
    QByteArray m_stdoutBuffer;
    QByteArray m_stderrBuffer;
    bool m_triedPkexec = false;
    bool m_userStopped = false;
    bool m_allowPkexec = true;
    QString m_captureHelperOverride;
    std::unique_ptr<QTemporaryDir> m_captureTempDir;
    QString m_recordedPcapPath;
    QString m_selectedDeviceIp;

    OllamaClient m_ollama;
    bool m_ollamaAvailable = false;
    QStringList m_ollamaModels;
    QString m_selectedModel;
    bool m_autoReviewAfterScan = true;
    QString m_aiVerdict;
    QString m_aiConfidence;
    QString m_aiSummary;
    QVariantList m_aiAdditionalFindings;
    QString m_aiError;
    QString m_aiModelUsed;
    int m_aiTokensGenerated = 0;

    FilePicker *m_filePicker = nullptr;
};

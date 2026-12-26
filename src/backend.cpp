#include "backend.h"

#include "portalfilepicker.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>

namespace {

struct DurationPreset {
    const char *key;
    int seconds;
};

constexpr DurationPreset kDurationPresets[] = {
    {"15m", 15 * 60},
    {"30m", 30 * 60},
    {"1h", 60 * 60},
    {"2h", 2 * 60 * 60},
    {"4h", 4 * 60 * 60},
    {"continuous", 0},
};

} // namespace

Backend::Backend(QObject *parent, const QUrl &ollamaUrl, FilePicker *filePicker, bool autoProbeOllama)
    : QObject(parent),
      m_ollama(ollamaUrl, this),
      m_filePicker(filePicker ? filePicker : new PortalFilePicker(this)) {
    refreshInterfaces();

    // Only runs while a scan is active; never polls while idle.
    m_clockTimer.setInterval(1000);
    connect(&m_clockTimer, &QTimer::timeout, this, [this] {
        if (m_state != QStringLiteral("scanning"))
            return;
        m_elapsedSeconds = static_cast<int>(m_scanClock.elapsed() / 1000);
        emit timerChanged();
    });

    // Coalesces high-rate packet updates into at most 4 UI refreshes per second.
    m_uiFlushTimer.setSingleShot(true);
    m_uiFlushTimer.setInterval(250);
    connect(&m_uiFlushTimer, &QTimer::timeout, this, [this] {
        if (m_statsDirty) {
            m_statsDirty = false;
            emit statsChanged();
        }
        if (m_anomaliesDirty) {
            m_anomaliesDirty = false;
            clampSelection();
            emit anomaliesChanged();
            emit selectionChanged();
        }
    });

    m_noticeTimer.setSingleShot(true);
    m_noticeTimer.setInterval(4000);
    connect(&m_noticeTimer, &QTimer::timeout, this, [this] {
        if (!m_statusNoticeCode.isEmpty()) {
            m_statusNoticeCode.clear();
            m_statusNoticeArg.clear();
            emit statusNoticeChanged();
        }
    });

    connect(&m_ollama, &OllamaClient::modelsRefreshed, this,
            [this](bool available, const QStringList &models, const QString &error) {
        m_ollamaAvailable = available;
        m_ollamaModels = models;
        if (!available) {
            if (!error.isEmpty())
                m_aiError = error;
        } else {
            if (m_selectedModel.isEmpty() || !m_ollamaModels.contains(m_selectedModel))
                m_selectedModel = m_ollamaModels.isEmpty() ? QString() : m_ollamaModels.first();
            m_aiError.clear();
        }
        emit aiChanged();
    });

    connect(&m_ollama, &OllamaClient::analysisProgress, this, [this](int tokens) {
        if (m_aiTokensGenerated != tokens) {
            m_aiTokensGenerated = tokens;
            emit aiChanged();
        }
    });

    connect(&m_ollama, &OllamaClient::analysisFinished, this, [this](const OllamaReview &review) {
        m_aiModelUsed = review.model;
        m_aiVerdict = review.overallVerdict;
        m_aiConfidence = review.confidence;
        m_aiSummary = review.summary;
        m_aiError.clear();

        for (const OllamaAnomalyVerdict &v : review.anomalyReviews)
            m_engine.applyAiReview(v.id, v.verdict, v.reason, v.recommendation);

        // Apply local Ollama device-type guesses to discovered LAN nodes.
        for (const OllamaDeviceGuess &dg : review.deviceGuesses)
            m_engine.applyAiDeviceGuess(dg.ip, dg.deviceType, dg.category, dg.confidence, dg.reasoning, dg.dataRisk);

        // Promote abnormalities independently discovered by the local LLM directly
        // into the main Abnormalities list, replacing any prior AI-discovered items.
        m_engine.clearAiDiscoveredAnomalies();
        m_aiAdditionalFindings.clear();
        for (const OllamaDiscoveredAnomaly &f : review.discoveredAnomalies) {
            m_engine.addAiDiscoveredAnomaly(
                f.category, f.severity, f.verdict, f.title, f.reason, f.recommendation,
                f.srcIp, f.dstIp, f.protocol, f.dstPort);
            m_aiAdditionalFindings.append(QVariantMap{
                {QStringLiteral("title"), f.title},
                {QStringLiteral("category"), f.category},
                {QStringLiteral("severity"), f.severity},
                {QStringLiteral("reason"), f.reason},
            });
        }

        clampSelection();
        emit statsChanged();
        emit deviceSelectionChanged();
        emit anomaliesChanged();
        emit selectionChanged();
        emit aiChanged();
        showNotice(QStringLiteral("ai_review_done"), review.model);
    });

    connect(&m_ollama, &OllamaClient::analysisFailed, this, [this](const QString &error) {
        m_aiError = error;
        emit aiChanged();
    });

    if (autoProbeOllama)
        m_ollama.refreshModels();
}

Backend::~Backend() {
    m_ollama.cancel();
    if (m_captureProcess && m_captureProcess->state() != QProcess::NotRunning) {
        m_captureProcess->write("stop\n");
        m_captureProcess->closeWriteChannel();
        m_captureProcess->waitForFinished(1000);
    }
}

QVariantList Backend::interfaces() const {
    QVariantList out;
    for (const NetInterfaceInfo &info : m_interfaces) {
        out.append(QVariantMap{
            {QStringLiteral("name"), info.name},
            {QStringLiteral("kind"), info.kind},
            {QStringLiteral("up"), info.up},
        });
    }
    return out;
}

QString Backend::selectedInterfaceName() const {
    if (m_selectedInterfaceIndex < 0 || m_selectedInterfaceIndex >= m_interfaces.size())
        return {};
    return m_interfaces[m_selectedInterfaceIndex].name;
}

QVariantList Backend::durationPresets() const {
    QVariantList out;
    for (const DurationPreset &p : kDurationPresets) {
        out.append(QVariantMap{
            {QStringLiteral("key"), QString::fromLatin1(p.key)},
            {QStringLiteral("seconds"), p.seconds},
        });
    }
    return out;
}

int Backend::plannedDurationSeconds() const {
    const int count = static_cast<int>(std::size(kDurationPresets));
    if (m_selectedDurationIndex < 0 || m_selectedDurationIndex >= count)
        return 7200;
    return kDurationPresets[m_selectedDurationIndex].seconds;
}

int Backend::remainingSeconds() const {
    const int planned = plannedDurationSeconds();
    if (planned <= 0 || m_state != QStringLiteral("scanning"))
        return 0;
    return std::max(0, planned - m_elapsedSeconds);
}

double Backend::progress() const {
    const int planned = plannedDurationSeconds();
    if (planned <= 0)
        return 0.0;
    if (m_state == QStringLiteral("completed"))
        return 1.0;
    if (m_state != QStringLiteral("scanning"))
        return 0.0;
    return std::clamp(static_cast<double>(m_elapsedSeconds) / static_cast<double>(planned), 0.0, 1.0);
}

bool Backend::hasRecordedPcap() const {
    return !m_recordedPcapPath.isEmpty() && QFileInfo::exists(m_recordedPcapPath) && QFileInfo(m_recordedPcapPath).size() > 0;
}

QVariantMap Backend::selectedDevice() const {
    const QVariantList nodes = networkNodes();
    if (nodes.isEmpty())
        return {};
    for (const QVariant &v : nodes) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("ip")).toString() == m_selectedDeviceIp)
            return m;
    }
    return nodes.first().toMap();
}

void Backend::selectDevice(const QString &ip) {
    if (m_selectedDeviceIp == ip)
        return;
    m_selectedDeviceIp = ip;
    emit deviceSelectionChanged();
}

QVariantList Backend::visibleAnomalies() const {
    QVariantList out;
    for (const AnomalyRecord &rec : m_engine.anomalies()) {
        if (rec.dismissed)
            continue;
        if (m_severityFilter != QStringLiteral("all") && rec.severity != m_severityFilter)
            continue;
        out.append(rec.toVariantMap());
    }
    return out;
}

QVariantMap Backend::selectedAnomaly() const {
    const QVariantList list = visibleAnomalies();
    if (m_selectedAnomalyIndex < 0 || m_selectedAnomalyIndex >= list.size())
        return {};
    return list[m_selectedAnomalyIndex].toMap();
}

void Backend::refreshInterfaces() {
    const QString prevName = selectedInterfaceName();
    m_interfaces = CaptureWorker::listInterfaces();
    m_selectedInterfaceIndex = 0;
    if (!prevName.isEmpty()) {
        for (int i = 0; i < m_interfaces.size(); ++i) {
            if (m_interfaces[i].name == prevName) {
                m_selectedInterfaceIndex = i;
                break;
            }
        }
    }
    emit interfacesChanged();
    emit configChanged();
}

void Backend::selectInterface(int index) {
    if (scanning() || index < 0 || index >= m_interfaces.size() || index == m_selectedInterfaceIndex)
        return;
    m_selectedInterfaceIndex = index;
    emit configChanged();
}

void Backend::selectDuration(int index) {
    const int count = static_cast<int>(std::size(kDurationPresets));
    if (scanning() || index < 0 || index >= count || index == m_selectedDurationIndex)
        return;
    m_selectedDurationIndex = index;
    emit configChanged();
    emit timerChanged();
}

void Backend::toggleScan() {
    if (scanning())
        stopScan();
    else
        startScan();
}

void Backend::startScan() {
    if (scanning())
        return;
    const QString iface = selectedInterfaceName();
    if (iface.isEmpty()) {
        m_state = QStringLiteral("error");
        m_errorCode = QStringLiteral("no_interface");
        m_errorDetail.clear();
        emit stateChanged();
        return;
    }

    m_ollama.cancel();
    clearAiReview();
    m_engine.reset(iface, QDateTime::currentMSecsSinceEpoch());
    m_undoStack.clear();
    m_redoStack.clear();
    m_selectedAnomalyIndex = -1;
    m_selectedDeviceIp.clear();
    m_elapsedSeconds = 0;
    m_errorCode.clear();
    m_errorDetail.clear();
    m_sourceLabel = iface;
    m_triedPkexec = false;
    m_userStopped = false;
    m_captureTempDir = std::make_unique<QTemporaryDir>();
    m_recordedPcapPath = m_captureTempDir->isValid()
        ? m_captureTempDir->filePath(QStringLiteral("capture.pcap")) : QString();
    m_state = QStringLiteral("scanning");

    emit stateChanged();
    emit statsChanged();
    emit deviceSelectionChanged();
    emit anomaliesChanged();
    emit selectionChanged();
    emit timerChanged();

    launchCaptureProcess(false);
}

void Backend::launchCaptureProcess(bool elevated) {
    if (m_captureProcess) {
        m_captureProcess->disconnect(this);
        if (m_captureProcess->state() != QProcess::NotRunning)
            m_captureProcess->kill();
        m_captureProcess.reset();
    }

    m_stdoutBuffer.clear();
    m_stderrBuffer.clear();

    const QString helper = m_captureHelperOverride.isEmpty()
        ? QCoreApplication::applicationFilePath()
        : m_captureHelperOverride;
    const QString iface = selectedInterfaceName();
    const int duration = plannedDurationSeconds();

    QString program = helper;
    QStringList args = {
        QStringLiteral("capture"),
        QStringLiteral("--interface"), iface,
        QStringLiteral("--duration"), QString::number(duration),
    };
    if (!m_recordedPcapPath.isEmpty()) {
        args << QStringLiteral("--dump") << m_recordedPcapPath;
    }
    if (elevated) {
        args.prepend(program);
        program = QStringLiteral("pkexec");
        m_state = QStringLiteral("authorizing");
        emit stateChanged();
    }

    m_captureProcess = std::make_unique<QProcess>(this);
    connect(m_captureProcess.get(), &QProcess::readyReadStandardOutput, this, &Backend::handleCaptureStdout);
    connect(m_captureProcess.get(), &QProcess::readyReadStandardError, this, [this] {
        if (m_captureProcess)
            m_stderrBuffer.append(m_captureProcess->readAllStandardError());
    });
    connect(m_captureProcess.get(), &QProcess::finished, this, &Backend::handleCaptureFinished);
    connect(m_captureProcess.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
        if (err == QProcess::FailedToStart) {
            m_clockTimer.stop();
            m_state = QStringLiteral("error");
            m_errorCode = m_triedPkexec ? QStringLiteral("pkexec_missing") : QStringLiteral("capture_failed");
            m_errorDetail = m_captureProcess ? m_captureProcess->errorString() : QString();
            emit stateChanged();
        }
    });

    m_captureProcess->start(program, args, QIODevice::ReadWrite);
}

void Backend::handleCaptureStdout() {
    if (!m_captureProcess)
        return;
    m_stdoutBuffer.append(m_captureProcess->readAllStandardOutput());

    int newline = -1;
    while ((newline = m_stdoutBuffer.indexOf('\n')) >= 0) {
        const QByteArray line = m_stdoutBuffer.left(newline).trimmed();
        m_stdoutBuffer.remove(0, newline + 1);
        if (line.isEmpty())
            continue;

        const QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject())
            continue;
        const QJsonObject obj = doc.object();
        const QString type = obj.value(QStringLiteral("type")).toString();

        if (type == QStringLiteral("started")) {
            m_state = QStringLiteral("scanning");
            m_scanClock.start();
            m_elapsedSeconds = 0;
            m_clockTimer.start();
            emit stateChanged();
            emit timerChanged();
        } else if (type == QStringLiteral("pkt")) {
            PacketSummary pkt;
            if (PacketSummary::fromJson(obj, &pkt)) {
                const bool changedAnomaly = m_engine.ingest(pkt);
                m_statsDirty = true;
                if (changedAnomaly)
                    m_anomaliesDirty = true;
                if (!m_uiFlushTimer.isActive())
                    m_uiFlushTimer.start();
            }
        }
    }
}

void Backend::handleCaptureFinished(int exitCode, QProcess::ExitStatus exitStatus) {
    handleCaptureStdout();
    if (m_captureProcess)
        m_stderrBuffer.append(m_captureProcess->readAllStandardError());

    m_clockTimer.stop();
    m_uiFlushTimer.stop();

    // If unprivileged capture failed with permission denied, escalate once via pkexec.
    if (exitStatus == QProcess::NormalExit && exitCode == CaptureWorker::ExitPermissionDenied
        && !m_triedPkexec && m_allowPkexec && !m_userStopped) {
        m_triedPkexec = true;
        launchCaptureProcess(true);
        return;
    }

    if (m_statsDirty) {
        m_statsDirty = false;
        emit statsChanged();
    }
    if (m_anomaliesDirty) {
        m_anomaliesDirty = false;
        clampSelection();
        emit anomaliesChanged();
        emit selectionChanged();
    }

    if (m_userStopped || (exitStatus == QProcess::NormalExit && exitCode == 0)) {
        m_state = QStringLiteral("completed");
        m_errorCode.clear();
        m_errorDetail.clear();
        emit stateChanged();
        emit timerChanged();
        emit statsChanged();

        // Automatically run local post-scan Ollama review when a timed scan completes naturally.
        if (!m_userStopped && m_autoReviewAfterScan && m_ollamaAvailable
            && !m_selectedModel.isEmpty() && m_engine.totalPackets() > 0) {
            analyzeWithLocalAi();
        }
        return;
    }

    // Report exact diagnostic error; never silently degrade.
    QString errMessage = QString::fromUtf8(m_stderrBuffer).trimmed();
    const QJsonDocument errDoc = QJsonDocument::fromJson(m_stderrBuffer.trimmed());
    if (errDoc.isObject() && errDoc.object().contains(QStringLiteral("message")))
        errMessage = errDoc.object().value(QStringLiteral("message")).toString();

    m_state = QStringLiteral("error");
    if (exitCode == CaptureWorker::ExitPermissionDenied || exitCode == 126 || exitCode == 127)
        m_errorCode = QStringLiteral("permission_denied");
    else
        m_errorCode = QStringLiteral("capture_failed");
    m_errorDetail = errMessage;
    emit stateChanged();
}

void Backend::stopScan() {
    if (!scanning())
        return;
    m_userStopped = true;
    m_clockTimer.stop();

    if (m_captureProcess && m_captureProcess->state() != QProcess::NotRunning) {
        m_captureProcess->write("stop\n");
        m_captureProcess->closeWriteChannel();
        // Non-elevated process fallback if stdin close didn't terminate it promptly.
        if (!m_triedPkexec) {
            QProcess *proc = m_captureProcess.get();
            QTimer::singleShot(1500, proc, [proc] {
                if (proc->state() != QProcess::NotRunning)
                    proc->terminate();
            });
        }
    } else {
        m_state = QStringLiteral("completed");
        emit stateChanged();
    }
}

void Backend::clearSession() {
    if (scanning())
        return;
    m_ollama.cancel();
    clearAiReview();
    m_engine.reset(selectedInterfaceName(), 0);
    m_undoStack.clear();
    m_redoStack.clear();
    m_selectedAnomalyIndex = -1;
    m_selectedDeviceIp.clear();
    m_recordedPcapPath.clear();
    m_captureTempDir.reset();
    m_elapsedSeconds = 0;
    m_state = QStringLiteral("idle");
    m_errorCode.clear();
    m_errorDetail.clear();
    m_sourceLabel.clear();

    emit stateChanged();
    emit timerChanged();
    emit statsChanged();
    emit deviceSelectionChanged();
    emit anomaliesChanged();
    emit selectionChanged();
}

void Backend::setSeverityFilter(const QString &filter) {
    if (m_severityFilter == filter)
        return;
    m_severityFilter = filter;
    clampSelection();
    emit anomaliesChanged();
    emit selectionChanged();
}

void Backend::cycleSeverityFilter() {
    static const QStringList order = {
        QStringLiteral("all"), QStringLiteral("high"), QStringLiteral("medium"), QStringLiteral("low")
    };
    const int idx = order.indexOf(m_severityFilter);
    setSeverityFilter(order[(idx + 1) % order.size()]);
}

void Backend::selectAnomaly(int index) {
    const int count = visibleAnomalies().size();
    const int clamped = (index < 0 || index >= count) ? -1 : index;
    if (clamped == m_selectedAnomalyIndex)
        return;
    m_selectedAnomalyIndex = clamped;
    emit selectionChanged();
}

void Backend::dismissSelected() {
    const QVariantMap cur = selectedAnomaly();
    const QString id = cur.value(QStringLiteral("id")).toString();
    if (!id.isEmpty())
        dismissAnomaly(id);
}

void Backend::dismissAnomaly(const QString &id) {
    if (!m_engine.setDismissed(id, true))
        return;
    m_undoStack.append(id);
    m_redoStack.clear();
    clampSelection();
    emit anomaliesChanged();
    emit selectionChanged();
}

void Backend::undo() {
    if (m_undoStack.isEmpty())
        return;
    const QString id = m_undoStack.takeLast();
    if (m_engine.setDismissed(id, false)) {
        m_redoStack.append(id);
        clampSelection();
        emit anomaliesChanged();
        emit selectionChanged();
    }
}

void Backend::redo() {
    if (m_redoStack.isEmpty())
        return;
    const QString id = m_redoStack.takeLast();
    if (m_engine.setDismissed(id, true)) {
        m_undoStack.append(id);
        clampSelection();
        emit anomaliesChanged();
        emit selectionChanged();
    }
}

void Backend::copySelectedAnomaly() {
    const QVariantMap cur = selectedAnomaly();
    if (cur.isEmpty())
        return;
    QStringList lines;
    lines << QStringLiteral("[%1] %2 (%3)")
                 .arg(cur.value(QStringLiteral("severity")).toString().toUpper(),
                      cur.value(QStringLiteral("title")).toString(),
                      cur.value(QStringLiteral("id")).toString());
    lines << cur.value(QStringLiteral("detail")).toString();
    if (!cur.value(QStringLiteral("srcIp")).toString().isEmpty()) {
        lines << QStringLiteral("Source: %1  Destination: %2  Protocol: %3")
                     .arg(cur.value(QStringLiteral("srcIp")).toString(),
                          cur.value(QStringLiteral("dstIp")).toString(),
                          cur.value(QStringLiteral("protocol")).toString());
    }
    if (!cur.value(QStringLiteral("aiVerdict")).toString().isEmpty()) {
        lines << QStringLiteral("Local AI (%1): %2 — %3")
                     .arg(m_aiModelUsed,
                          cur.value(QStringLiteral("aiVerdict")).toString(),
                          cur.value(QStringLiteral("aiReason")).toString());
    }
    if (auto *cb = QGuiApplication::clipboard())
        cb->setText(lines.join(QChar('\n')));
    showNotice(QStringLiteral("copied"));
}

void Backend::refreshModels() {
    m_ollama.refreshModels();
}

void Backend::selectModel(const QString &model) {
    if (m_selectedModel == model)
        return;
    m_selectedModel = model;
    emit aiChanged();
}

void Backend::setAutoReviewAfterScan(bool enabled) {
    if (m_autoReviewAfterScan == enabled)
        return;
    m_autoReviewAfterScan = enabled;
    emit aiChanged();
}

void Backend::analyzeWithLocalAi() {
    if (m_ollama.isBusy())
        return;
    if (m_engine.totalPackets() == 0) {
        m_aiError = QStringLiteral("No recorded traffic to analyze yet.");
        emit aiChanged();
        return;
    }
    if (m_selectedModel.isEmpty()) {
        m_aiError = QStringLiteral("No local Ollama model available.");
        emit aiChanged();
        return;
    }

    m_aiError.clear();
    m_aiTokensGenerated = 0;
    m_ollama.analyzeSession(m_selectedModel, m_engine.buildSessionDigest(plannedDurationSeconds()));
    emit aiChanged();
}

void Backend::cancelAiReview() {
    if (!m_ollama.isBusy())
        return;
    m_ollama.cancel();
    emit aiChanged();
}

void Backend::openPcapDialog() {
    if (scanning() || !m_filePicker)
        return;
    m_filePicker->openFile(
        tr("Open packet capture"),
        tr("Packet captures"),
        {QStringLiteral("*.pcap"), QStringLiteral("*.pcapng"), QStringLiteral("*.cap")},
        [this](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                showNotice(QStringLiteral("open_failed"), error);
                return;
            }
            if (!path.isEmpty())
                loadPcapFile(path);
        });
}

bool Backend::loadPcapFile(const QString &path) {
    if (scanning())
        return false;
    m_ollama.cancel();
    clearAiReview();

    QString err;
    if (!CaptureWorker::analyzePcapFile(path, &m_engine, &err)) {
        m_state = QStringLiteral("error");
        m_errorCode = QStringLiteral("open_failed");
        m_errorDetail = err;
        emit stateChanged();
        return false;
    }

    m_undoStack.clear();
    m_redoStack.clear();
    m_recordedPcapPath = path;
    m_captureTempDir.reset();
    m_selectedDeviceIp.clear();
    m_sourceLabel = QFileInfo(path).fileName();
    m_elapsedSeconds = m_engine.startMs() > 0 && m_engine.lastPacketMs() >= m_engine.startMs()
        ? static_cast<int>((m_engine.lastPacketMs() - m_engine.startMs()) / 1000) : 0;
    m_state = QStringLiteral("completed");
    m_errorCode.clear();
    m_errorDetail.clear();
    m_selectedAnomalyIndex = visibleAnomalies().isEmpty() ? -1 : 0;

    emit stateChanged();
    emit timerChanged();
    emit statsChanged();
    emit deviceSelectionChanged();
    emit anomaliesChanged();
    emit selectionChanged();
    return true;
}

void Backend::savePcapDialog() {
    if (!m_filePicker || !hasRecordedPcap())
        return;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString suggested = QStringLiteral("wirewatch-%1.pcap").arg(stamp);
    m_filePicker->saveFile(
        tr("Save packet capture"),
        suggested,
        tr("Packet captures"),
        {QStringLiteral("*.pcap")},
        [this](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                showNotice(QStringLiteral("save_pcap_failed"), error);
                return;
            }
            if (path.isEmpty())
                return;
            QString saveErr;
            if (savePcapToFile(path, &saveErr))
                showNotice(QStringLiteral("pcap_saved"), QFileInfo(path).fileName());
            else
                showNotice(QStringLiteral("save_pcap_failed"), saveErr);
        });
}

bool Backend::savePcapToFile(const QString &path, QString *errorOut) {
    if (!hasRecordedPcap()) {
        if (errorOut)
            *errorOut = QStringLiteral("No recorded packet capture available.");
        return false;
    }
    QFile src(m_recordedPcapPath);
    if (!src.open(QIODevice::ReadOnly)) {
        if (errorOut)
            *errorOut = src.errorString();
        return false;
    }
    QSaveFile dst(path);
    dst.setDirectWriteFallback(false);
    if (!dst.open(QIODevice::WriteOnly)) {
        if (errorOut)
            *errorOut = dst.errorString();
        return false;
    }
    QByteArray buf(65536, Qt::Uninitialized);
    while (!src.atEnd()) {
        const qint64 n = src.read(buf.data(), buf.size());
        if (n < 0 || dst.write(buf.constData(), n) != n) {
            if (errorOut)
                *errorOut = dst.errorString();
            return false;
        }
    }
    if (!dst.commit()) {
        if (errorOut)
            *errorOut = dst.errorString();
        return false;
    }
    return true;
}

void Backend::exportReportDialog() {
    if (!m_filePicker || !hasSessionData())
        return;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString suggested = QStringLiteral("wirewatch-report-%1.json").arg(stamp);
    m_filePicker->saveFile(
        tr("Export scan report"),
        suggested,
        tr("JSON report"),
        {QStringLiteral("*.json")},
        [this](const QString &path, const QString &error) {
            if (!error.isEmpty()) {
                showNotice(QStringLiteral("export_failed"), error);
                return;
            }
            if (path.isEmpty())
                return;
            QString saveErr;
            if (exportReportToFile(path, &saveErr))
                showNotice(QStringLiteral("exported"), QFileInfo(path).fileName());
            else
                showNotice(QStringLiteral("export_failed"), saveErr);
        });
}

bool Backend::exportReportToFile(const QString &path, QString *errorOut) {
    // Atomic save: never truncate an existing file in place if a temp file can't be written.
    QSaveFile file(path);
    file.setDirectWriteFallback(false);
    if (!file.open(QIODevice::WriteOnly)) {
        if (errorOut)
            *errorOut = file.errorString();
        return false;
    }
    const QByteArray json = QJsonDocument(buildFullReportJson()).toJson(QJsonDocument::Indented);
    if (file.write(json) != json.size() || !file.commit()) {
        if (errorOut)
            *errorOut = file.errorString();
        return false;
    }
    return true;
}

void Backend::setCaptureHelperForTest(const QString &program, bool allowPkexec) {
    m_captureHelperOverride = program;
    m_allowPkexec = allowPkexec;
}

void Backend::ingestPacketForTest(const PacketSummary &pkt) {
    m_engine.ingest(pkt);
    if (m_sourceLabel.isEmpty())
        m_sourceLabel = selectedInterfaceName();
    clampSelection();
    emit statsChanged();
    emit anomaliesChanged();
    emit selectionChanged();
}

void Backend::clearAiReview() {
    m_aiVerdict.clear();
    m_aiConfidence.clear();
    m_aiSummary.clear();
    m_aiAdditionalFindings.clear();
    m_aiError.clear();
    m_aiModelUsed.clear();
    m_aiTokensGenerated = 0;
    emit aiChanged();
}

void Backend::showNotice(const QString &code, const QString &arg) {
    m_statusNoticeCode = code;
    m_statusNoticeArg = arg;
    emit statusNoticeChanged();
    m_noticeTimer.start();
}

void Backend::clampSelection() {
    const int count = visibleAnomalies().size();
    if (count == 0)
        m_selectedAnomalyIndex = -1;
    else if (m_selectedAnomalyIndex < 0)
        m_selectedAnomalyIndex = 0;
    else if (m_selectedAnomalyIndex >= count)
        m_selectedAnomalyIndex = count - 1;
}

QJsonObject Backend::buildFullReportJson() const {
    QJsonObject report;
    report.insert(QStringLiteral("application"), QStringLiteral("wirewatch"));
    report.insert(QStringLiteral("exported_at"), QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
    report.insert(QStringLiteral("source"), m_sourceLabel);
    report.insert(QStringLiteral("session_digest"), m_engine.buildSessionDigest(plannedDurationSeconds()));

    if (!m_aiVerdict.isEmpty() || !m_aiSummary.isEmpty()) {
        QJsonObject ai;
        ai.insert(QStringLiteral("model"), m_aiModelUsed);
        ai.insert(QStringLiteral("endpoint"), m_ollama.baseUrl().toString());
        ai.insert(QStringLiteral("overall_verdict"), m_aiVerdict);
        ai.insert(QStringLiteral("confidence"), m_aiConfidence);
        ai.insert(QStringLiteral("summary"), m_aiSummary);
        QJsonArray findings;
        for (const QVariant &v : m_aiAdditionalFindings) {
            const QVariantMap m = v.toMap();
            findings.append(QJsonObject{
                {QStringLiteral("title"), m.value(QStringLiteral("title")).toString()},
                {QStringLiteral("severity"), m.value(QStringLiteral("severity")).toString()},
                {QStringLiteral("reason"), m.value(QStringLiteral("reason")).toString()},
            });
        }
        ai.insert(QStringLiteral("additional_findings"), findings);
        report.insert(QStringLiteral("local_ai_review"), ai);
    }
    return report;
}

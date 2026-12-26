#include "ollamaclient.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QNetworkRequest>
#include <QRegularExpression>

#include <algorithm>

namespace {

constexpr int TagsTimeoutMs = 3000;
// Per-chunk stall timeout while streaming tokens from local Ollama.
constexpr int AnalysisTimeoutMs = 300000;

QString normalizeVerdict(const QString &raw, const QStringList &allowed, const QString &fallback) {
    const QString lower = raw.trimmed().toLower();
    return allowed.contains(lower) ? lower : fallback;
}

QJsonObject buildResponseSchema() {
    auto prop = [](const QString &type, const QStringList &values = {}) {
        QJsonObject o;
        o.insert(QStringLiteral("type"), type);
        if (!values.isEmpty())
            o.insert(QStringLiteral("enum"), QJsonArray::fromStringList(values));
        return o;
    };

    QJsonObject reviewItem;
    reviewItem.insert(QStringLiteral("type"), QStringLiteral("object"));
    reviewItem.insert(QStringLiteral("properties"), QJsonObject{
        {QStringLiteral("id"), prop(QStringLiteral("string"))},
        {QStringLiteral("verdict"), prop(QStringLiteral("string"), {QStringLiteral("benign"), QStringLiteral("suspicious"), QStringLiteral("malicious")})},
        {QStringLiteral("reason"), prop(QStringLiteral("string"))},
        {QStringLiteral("recommendation"), prop(QStringLiteral("string"))},
    });
    reviewItem.insert(QStringLiteral("required"), QJsonArray{
        QStringLiteral("id"), QStringLiteral("verdict"), QStringLiteral("reason"), QStringLiteral("recommendation")
    });

    QJsonObject discoveredItem;
    discoveredItem.insert(QStringLiteral("type"), QStringLiteral("object"));
    discoveredItem.insert(QStringLiteral("properties"), QJsonObject{
        {QStringLiteral("title"), prop(QStringLiteral("string"))},
        {QStringLiteral("category"), prop(QStringLiteral("string"), {QStringLiteral("intrusion"), QStringLiteral("privacy")})},
        {QStringLiteral("severity"), prop(QStringLiteral("string"), {QStringLiteral("high"), QStringLiteral("medium"), QStringLiteral("low")})},
        {QStringLiteral("verdict"), prop(QStringLiteral("string"), {QStringLiteral("suspicious"), QStringLiteral("malicious")})},
        {QStringLiteral("src_ip"), prop(QStringLiteral("string"))},
        {QStringLiteral("dst_ip"), prop(QStringLiteral("string"))},
        {QStringLiteral("protocol"), prop(QStringLiteral("string"))},
        {QStringLiteral("dst_port"), prop(QStringLiteral("integer"))},
        {QStringLiteral("reason"), prop(QStringLiteral("string"))},
        {QStringLiteral("recommendation"), prop(QStringLiteral("string"))},
    });
    discoveredItem.insert(QStringLiteral("required"), QJsonArray{
        QStringLiteral("title"), QStringLiteral("category"), QStringLiteral("severity"), QStringLiteral("verdict"),
        QStringLiteral("src_ip"), QStringLiteral("dst_ip"), QStringLiteral("protocol"),
        QStringLiteral("dst_port"), QStringLiteral("reason"), QStringLiteral("recommendation")
    });

    QJsonObject deviceItem;
    deviceItem.insert(QStringLiteral("type"), QStringLiteral("object"));
    deviceItem.insert(QStringLiteral("properties"), QJsonObject{
        {QStringLiteral("ip"), prop(QStringLiteral("string"))},
        {QStringLiteral("device_type"), prop(QStringLiteral("string"))},
        {QStringLiteral("category"), prop(QStringLiteral("string"), {
            QStringLiteral("router"), QStringLiteral("computer"), QStringLiteral("phone"),
            QStringLiteral("tv"), QStringLiteral("iot"), QStringLiteral("printer"),
            QStringLiteral("server"), QStringLiteral("unknown")
        })},
        {QStringLiteral("confidence"), prop(QStringLiteral("string"), {QStringLiteral("high"), QStringLiteral("medium"), QStringLiteral("low")})},
        {QStringLiteral("reasoning"), prop(QStringLiteral("string"))},
        {QStringLiteral("data_risk"), prop(QStringLiteral("string"), {QStringLiteral("normal"), QStringLiteral("chatty_vendor"), QStringLiteral("suspicious")})},
    });
    deviceItem.insert(QStringLiteral("required"), QJsonArray{
        QStringLiteral("ip"), QStringLiteral("device_type"), QStringLiteral("category"),
        QStringLiteral("confidence"), QStringLiteral("reasoning"), QStringLiteral("data_risk")
    });

    QJsonObject schema;
    schema.insert(QStringLiteral("type"), QStringLiteral("object"));
    schema.insert(QStringLiteral("properties"), QJsonObject{
        {QStringLiteral("overall_verdict"), prop(QStringLiteral("string"), {QStringLiteral("normal"), QStringLiteral("suspicious"), QStringLiteral("high_risk")})},
        {QStringLiteral("confidence"), prop(QStringLiteral("string"), {QStringLiteral("low"), QStringLiteral("medium"), QStringLiteral("high")})},
        {QStringLiteral("summary"), prop(QStringLiteral("string"))},
        {QStringLiteral("device_guesses"), QJsonObject{{QStringLiteral("type"), QStringLiteral("array")}, {QStringLiteral("items"), deviceItem}}},
        {QStringLiteral("anomaly_reviews"), QJsonObject{{QStringLiteral("type"), QStringLiteral("array")}, {QStringLiteral("items"), reviewItem}}},
        {QStringLiteral("discovered_anomalies"), QJsonObject{{QStringLiteral("type"), QStringLiteral("array")}, {QStringLiteral("items"), discoveredItem}}},
    });
    schema.insert(QStringLiteral("required"), QJsonArray{
        QStringLiteral("overall_verdict"), QStringLiteral("confidence"), QStringLiteral("summary"),
        QStringLiteral("device_guesses"), QStringLiteral("anomaly_reviews"), QStringLiteral("discovered_anomalies")
    });
    return schema;
}

int modelPreferenceRank(const QString &name) {
    if (name == QStringLiteral("qwen3.5:9b"))
        return 0;
    if (name.startsWith(QStringLiteral("qwen3.5:9b")))
        return 1;
    if (name.contains(QStringLiteral("qwen3.5")) && name.contains(QStringLiteral("9b")))
        return 2;
    if (name.startsWith(QStringLiteral("qwen3.5:4b")))
        return 3;
    if (name.contains(QStringLiteral("qwen3")))
        return 4;
    return 5;
}

} // namespace

OllamaClient::OllamaClient(const QUrl &baseUrl, QObject *parent)
    : QObject(parent), m_baseUrl(baseUrl) {}

bool OllamaClient::isLocalEndpoint(const QUrl &url) {
    if (!url.isValid())
        return false;
    const QString scheme = url.scheme().toLower();
    if (scheme != QStringLiteral("http") && scheme != QStringLiteral("https"))
        return false;
    const QString host = url.host().toLower();
    return host == QStringLiteral("127.0.0.1")
        || host == QStringLiteral("localhost")
        || host == QStringLiteral("::1");
}

void OllamaClient::refreshModels() {
    if (!isLocalEndpoint(m_baseUrl)) {
        emit modelsRefreshed(false, {}, QStringLiteral("Blocked non-local Ollama endpoint."));
        return;
    }
    if (QNetworkReply *oldReply = m_tagsReply.data()) {
        m_tagsReply.clear();
        oldReply->disconnect(this);
        oldReply->abort();
        oldReply->deleteLater();
    }

    QUrl url = m_baseUrl;
    url.setPath(QStringLiteral("/api/tags"));
    QNetworkRequest req(url);
    req.setTransferTimeout(TagsTimeoutMs);
    m_tagsReply = m_nam.get(req);

    connect(m_tagsReply, &QNetworkReply::finished, this, [this, reply = m_tagsReply] {
        if (!reply)
            return;
        reply->deleteLater();
        if (m_tagsReply == reply)
            m_tagsReply.clear();

        if (reply->error() != QNetworkReply::NoError) {
            emit modelsRefreshed(false, {}, reply->errorString());
            return;
        }

        const QJsonDocument doc = QJsonDocument::fromJson(reply->readAll());
        const QJsonArray modelsArray = doc.object().value(QStringLiteral("models")).toArray();
        QStringList names;
        for (const QJsonValue &val : modelsArray) {
            const QString name = val.toObject().value(QStringLiteral("name")).toString();
            if (!name.isEmpty())
                names.append(name);
        }
        std::sort(names.begin(), names.end(), [](const QString &a, const QString &b) {
            const int ra = modelPreferenceRank(a);
            const int rb = modelPreferenceRank(b);
            if (ra != rb)
                return ra < rb;
            return a < b;
        });
        emit modelsRefreshed(true, names, {});
    });
}

void OllamaClient::analyzeSession(const QString &model, const QJsonObject &sessionDigest) {
    if (!isLocalEndpoint(m_baseUrl)) {
        emit analysisFailed(QStringLiteral("Refused to send network data to a non-local endpoint."));
        return;
    }
    if (model.trimmed().isEmpty()) {
        emit analysisFailed(QStringLiteral("No local Ollama model selected."));
        return;
    }

    cancel();

    const QString systemPrompt = QStringLiteral(
        "You are a local network security and privacy analyst running completely offline on the user's machine. "
        "You have three jobs using the recorded telemetry digest:\n"
        "1. DEVICE IDENTIFICATION (device_guesses): For each host in lan_devices, guess what kind of device it is "
        "(e.g. 'Home Router', 'Apple MacBook', 'iPhone', 'Roku Smart TV', 'Linux Workstation', 'IoT Sensor') using its "
        "OUI vendor, MAC privacy flag, DHCP hostname/vendor, TTL OS hint, mDNS services, DNS/TLS SNI domains, and ports. "
        "Rate its data_risk as normal, chatty_vendor (excessive commercial telemetry/tracking), or suspicious.\n"
        "2. INDEPENDENT ABNORMALITY DISCOVERY (discovered_anomalies): Do NOT merely repeat flagged_anomalies. "
        "Scrutinize lan_devices, top_flows, asymmetric_upload_flows, unusual_port_flows, rare_or_notable_dns, and timeline for BOTH:\n"
        "   - category='intrusion': slow port probes, data exfiltration, C2/beaconing, odd ports, spoofing, unauthorized lateral access, "
        "or behavior that does not match the guessed device type (e.g. a TV or printer probing LAN ports).\n"
        "   - category='privacy': irresponsible outgoing commercial vendor data collection (smart TVs sending ACR/viewing logs, "
        "OS/app telemetry or analytics when idle, IoT cloud uploads, hidden ad-tracking/metrics SDKs).\n"
        "Report up to 8 of the most significant findings without duplicating flagged_anomalies.\n"
        "3. REVIEW RULE HINTS (anomaly_reviews): Evaluate flagged_anomalies, marking benign desktop traffic as benign and real "
        "intrusions or unwanted vendor data collection as suspicious or malicious.\n"
        "Keep every summary, reasoning, reason, and recommendation concise (1-2 short sentences). Respond ONLY with valid JSON.");

    const QString userPrompt = QStringLiteral("Recorded network telemetry digest:\n")
        + QString::fromUtf8(QJsonDocument(sessionDigest).toJson(QJsonDocument::Compact));

    const int estimatedTokens = static_cast<int>((systemPrompt.size() + userPrompt.size()) / 3) + 2400;
    int numCtx = 4096;
    if (estimatedTokens > 12288)
        numCtx = 16384;
    else if (estimatedTokens > 8192)
        numCtx = 12288;
    else if (estimatedTokens > 4096)
        numCtx = 8192;

    QJsonObject payload;
    payload.insert(QStringLiteral("model"), model);
    payload.insert(QStringLiteral("stream"), true);
    payload.insert(QStringLiteral("think"), false);
    payload.insert(QStringLiteral("format"), buildResponseSchema());
    payload.insert(QStringLiteral("options"), QJsonObject{
        {QStringLiteral("temperature"), 0.2},
        {QStringLiteral("num_ctx"), numCtx},
        {QStringLiteral("num_predict"), 1800},
    });
    payload.insert(QStringLiteral("messages"), QJsonArray{
        QJsonObject{{QStringLiteral("role"), QStringLiteral("system")}, {QStringLiteral("content"), systemPrompt}},
        QJsonObject{{QStringLiteral("role"), QStringLiteral("user")}, {QStringLiteral("content"), userPrompt}},
    });

    m_streamBuffer.clear();
    m_streamContent.clear();
    m_streamError.clear();
    m_streamTokens = 0;

    QUrl url = m_baseUrl;
    url.setPath(QStringLiteral("/api/chat"));
    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setTransferTimeout(AnalysisTimeoutMs);

    m_analysisReply = m_nam.post(req, QJsonDocument(payload).toJson(QJsonDocument::Compact));
    connect(m_analysisReply, &QNetworkReply::readyRead, this, [this, reply = m_analysisReply] {
        if (!reply || m_analysisReply != reply)
            return;
        m_streamBuffer.append(reply->readAll());
        processStreamBuffer();
    });
    connect(m_analysisReply, &QNetworkReply::finished, this, [this, reply = m_analysisReply, model] {
        if (!reply)
            return;
        reply->deleteLater();
        if (m_analysisReply == reply)
            m_analysisReply.clear();

        if (reply->error() == QNetworkReply::OperationCanceledError)
            return;
        if (reply->error() != QNetworkReply::NoError) {
            emit analysisFailed(reply->errorString());
            return;
        }

        m_streamBuffer.append(reply->readAll());
        processStreamBuffer();
        if (!m_streamBuffer.trimmed().isEmpty()) {
            m_streamBuffer.append('\n');
            processStreamBuffer();
        }

        if (!m_streamError.isEmpty()) {
            emit analysisFailed(m_streamError);
            return;
        }

        OllamaReview review;
        QString parseErr;
        if (!parseReviewJson(m_streamContent, model, &review, &parseErr)) {
            emit analysisFailed(parseErr);
            return;
        }
        emit analysisFinished(review);
    });
}

void OllamaClient::processStreamBuffer() {
    int nl = -1;
    bool emittedProgress = false;
    while ((nl = m_streamBuffer.indexOf('\n')) >= 0) {
        const QByteArray line = m_streamBuffer.left(nl).trimmed();
        m_streamBuffer.remove(0, nl + 1);
        if (line.isEmpty())
            continue;
        const QJsonDocument doc = QJsonDocument::fromJson(line);
        if (!doc.isObject())
            continue;
        const QJsonObject obj = doc.object();
        if (obj.contains(QStringLiteral("error"))) {
            m_streamError = obj.value(QStringLiteral("error")).toString();
            continue;
        }
        const QString piece = obj.value(QStringLiteral("message")).toObject()
            .value(QStringLiteral("content")).toString();
        if (!piece.isEmpty()) {
            m_streamContent.append(piece);
            m_streamTokens += 1;
            emittedProgress = true;
        }
    }
    if (emittedProgress)
        emit analysisProgress(m_streamTokens);
}

void OllamaClient::cancel() {
    if (QNetworkReply *reply = m_analysisReply.data()) {
        m_analysisReply.clear();
        reply->disconnect(this);
        reply->abort();
        reply->deleteLater();
    }
}

bool OllamaClient::parseReviewJson(const QString &content, const QString &model, OllamaReview *out, QString *errorOut) {
    if (!out)
        return false;

    QString cleaned = content.trimmed();
    static const QRegularExpression thinkRe(QStringLiteral("<think>[\\s\\S]*?</think>"));
    cleaned.remove(thinkRe);
    cleaned = cleaned.trimmed();

    const qsizetype firstBrace = cleaned.indexOf(QChar('{'));
    const qsizetype lastBrace = cleaned.lastIndexOf(QChar('}'));
    if (firstBrace < 0 || lastBrace <= firstBrace) {
        if (errorOut)
            *errorOut = QStringLiteral("Model reply did not contain JSON.");
        return false;
    }

    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(cleaned.mid(firstBrace, lastBrace - firstBrace + 1).toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errorOut)
            *errorOut = QStringLiteral("Could not parse model JSON: ") + err.errorString();
        return false;
    }

    const QJsonObject obj = doc.object();
    OllamaReview r;
    r.model = model;
    r.overallVerdict = normalizeVerdict(
        obj.value(QStringLiteral("overall_verdict")).toString(),
        {QStringLiteral("normal"), QStringLiteral("suspicious"), QStringLiteral("high_risk")},
        QStringLiteral("suspicious"));
    r.confidence = normalizeVerdict(
        obj.value(QStringLiteral("confidence")).toString(),
        {QStringLiteral("low"), QStringLiteral("medium"), QStringLiteral("high")},
        QStringLiteral("medium"));
    r.summary = obj.value(QStringLiteral("summary")).toString().trimmed();

    for (const QJsonValue &v : obj.value(QStringLiteral("device_guesses")).toArray()) {
        const QJsonObject item = v.toObject();
        OllamaDeviceGuess dg;
        dg.ip = item.value(QStringLiteral("ip")).toString().trimmed();
        dg.deviceType = item.value(QStringLiteral("device_type")).toString().trimmed();
        dg.category = normalizeVerdict(
            item.value(QStringLiteral("category")).toString(),
            {QStringLiteral("router"), QStringLiteral("computer"), QStringLiteral("phone"),
             QStringLiteral("tv"), QStringLiteral("iot"), QStringLiteral("printer"),
             QStringLiteral("server"), QStringLiteral("unknown")},
            QStringLiteral("unknown"));
        dg.confidence = normalizeVerdict(
            item.value(QStringLiteral("confidence")).toString(),
            {QStringLiteral("high"), QStringLiteral("medium"), QStringLiteral("low")},
            QStringLiteral("medium"));
        dg.reasoning = item.value(QStringLiteral("reasoning")).toString().trimmed();
        dg.dataRisk = normalizeVerdict(
            item.value(QStringLiteral("data_risk")).toString(),
            {QStringLiteral("normal"), QStringLiteral("chatty_vendor"), QStringLiteral("suspicious")},
            QStringLiteral("normal"));
        if (!dg.ip.isEmpty() && !dg.deviceType.isEmpty())
            r.deviceGuesses.append(dg);
    }

    for (const QJsonValue &v : obj.value(QStringLiteral("anomaly_reviews")).toArray()) {
        const QJsonObject item = v.toObject();
        OllamaAnomalyVerdict av;
        av.id = item.value(QStringLiteral("id")).toString().trimmed();
        av.verdict = normalizeVerdict(
            item.value(QStringLiteral("verdict")).toString(),
            {QStringLiteral("benign"), QStringLiteral("suspicious"), QStringLiteral("malicious")},
            QStringLiteral("suspicious"));
        av.reason = item.value(QStringLiteral("reason")).toString().trimmed();
        av.recommendation = item.value(QStringLiteral("recommendation")).toString().trimmed();
        if (!av.id.isEmpty())
            r.anomalyReviews.append(av);
    }

    const QJsonArray discoveredArr = obj.contains(QStringLiteral("discovered_anomalies"))
        ? obj.value(QStringLiteral("discovered_anomalies")).toArray()
        : obj.value(QStringLiteral("additional_findings")).toArray();

    for (const QJsonValue &v : discoveredArr) {
        const QJsonObject item = v.toObject();
        OllamaDiscoveredAnomaly da;
        da.title = item.value(QStringLiteral("title")).toString().trimmed();
        da.category = normalizeVerdict(
            item.value(QStringLiteral("category")).toString(),
            {QStringLiteral("intrusion"), QStringLiteral("privacy")},
            QStringLiteral("intrusion"));
        da.severity = normalizeVerdict(
            item.value(QStringLiteral("severity")).toString(),
            {QStringLiteral("high"), QStringLiteral("medium"), QStringLiteral("low")},
            QStringLiteral("medium"));
        da.verdict = normalizeVerdict(
            item.value(QStringLiteral("verdict")).toString(),
            {QStringLiteral("suspicious"), QStringLiteral("malicious")},
            QStringLiteral("suspicious"));
        da.srcIp = item.value(QStringLiteral("src_ip")).toString().trimmed();
        da.dstIp = item.value(QStringLiteral("dst_ip")).toString().trimmed();
        da.protocol = item.value(QStringLiteral("protocol")).toString().trimmed();
        da.dstPort = item.value(QStringLiteral("dst_port")).toInt();
        da.reason = item.value(QStringLiteral("reason")).toString().trimmed();
        da.recommendation = item.value(QStringLiteral("recommendation")).toString().trimmed();
        if (!da.title.isEmpty())
            r.discoveredAnomalies.append(da);
    }

    *out = r;
    return true;
}

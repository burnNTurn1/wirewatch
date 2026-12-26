#include "portalfilepicker.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QUrl>
#include <QUuid>

namespace {

constexpr auto PortalService = "org.freedesktop.portal.Desktop";
constexpr auto PortalPath = "/org/freedesktop/portal/desktop";
constexpr auto FileChooserInterface = "org.freedesktop.portal.FileChooser";
constexpr auto RequestInterface = "org.freedesktop.portal.Request";

struct PortalFilterRule {
    uint type = 0; // 0 = glob pattern
    QString pattern;
};

struct PortalFilter {
    QString name;
    QList<PortalFilterRule> rules;
};

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilterRule &rule) {
    arg.beginStructure();
    arg << rule.type << rule.pattern;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilterRule &rule) {
    arg.beginStructure();
    arg >> rule.type >> rule.pattern;
    arg.endStructure();
    return arg;
}

QDBusArgument &operator<<(QDBusArgument &arg, const PortalFilter &filter) {
    arg.beginStructure();
    arg << filter.name << filter.rules;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, PortalFilter &filter) {
    arg.beginStructure();
    arg >> filter.name >> filter.rules;
    arg.endStructure();
    return arg;
}

QVariant makeFilters(const QString &name, const QStringList &patterns) {
    qDBusRegisterMetaType<PortalFilterRule>();
    qDBusRegisterMetaType<QList<PortalFilterRule>>();
    qDBusRegisterMetaType<PortalFilter>();
    qDBusRegisterMetaType<QList<PortalFilter>>();

    PortalFilter filter;
    filter.name = name;
    for (const QString &pat : patterns)
        filter.rules.append(PortalFilterRule{0, pat});
    QList<PortalFilter> list{filter};
    return QVariant::fromValue(list);
}

} // namespace

Q_DECLARE_METATYPE(PortalFilterRule)
Q_DECLARE_METATYPE(QList<PortalFilterRule>)
Q_DECLARE_METATYPE(PortalFilter)
Q_DECLARE_METATYPE(QList<PortalFilter>)

PortalFilePicker::PortalFilePicker(QObject *parent)
    : FilePicker(parent),
      m_watcher(QString::fromLatin1(PortalService), QDBusConnection::sessionBus(),
                QDBusServiceWatcher::WatchForUnregistration, this) {
    connect(&m_watcher, &QDBusServiceWatcher::serviceUnregistered, this, &PortalFilePicker::onPortalVanished);
}

void PortalFilePicker::openFile(const QString &title, const QString &filterName, const QStringList &patterns,
                                Callback done) {
    QVariantMap options;
    if (!patterns.isEmpty())
        options.insert(QStringLiteral("filters"), makeFilters(filterName, patterns));
    invokePortal(QStringLiteral("OpenFile"), title, options, std::move(done));
}

void PortalFilePicker::saveFile(const QString &title, const QString &suggestedName, const QString &filterName,
                                const QStringList &patterns, Callback done) {
    QVariantMap options;
    if (!suggestedName.isEmpty())
        options.insert(QStringLiteral("current_name"), suggestedName);
    if (!patterns.isEmpty())
        options.insert(QStringLiteral("filters"), makeFilters(filterName, patterns));
    invokePortal(QStringLiteral("SaveFile"), title, options, std::move(done));
}

void PortalFilePicker::invokePortal(const QString &method, const QString &title, const QVariantMap &extraOptions,
                                    Callback done) {
    finishPending({}, QStringLiteral("Cancelled"));

    auto bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        if (done)
            done({}, QStringLiteral("D-Bus session bus is unavailable."));
        return;
    }

    const QString token = QStringLiteral("wirewatch_") + QUuid::createUuid().toString(QUuid::Id128);
    QString sender = bus.baseService();
    if (sender.startsWith(QChar(':')))
        sender.remove(0, 1);
    sender.replace(QChar('.'), QChar('_'));

    m_activeRequestPath = QStringLiteral("/org/freedesktop/portal/desktop/request/%1/%2").arg(sender, token);
    m_pendingCallback = std::move(done);

    bus.connect(QString::fromLatin1(PortalService), m_activeRequestPath, QString::fromLatin1(RequestInterface),
                QStringLiteral("Response"), this, SLOT(onPortalResponse(uint, QVariantMap)));

    QVariantMap options = extraOptions;
    options.insert(QStringLiteral("handle_token"), token);

    QDBusMessage call = QDBusMessage::createMethodCall(
        QString::fromLatin1(PortalService), QString::fromLatin1(PortalPath),
        QString::fromLatin1(FileChooserInterface), method);
    call << QString() << title << options;

    const QDBusMessage reply = bus.call(call);
    if (reply.type() == QDBusMessage::ErrorMessage)
        finishPending({}, reply.errorMessage());
}

void PortalFilePicker::onPortalResponse(uint response, const QVariantMap &results) {
    if (response != 0) {
        finishPending({}, {});
        return;
    }
    const QStringList uris = results.value(QStringLiteral("uris")).toStringList();
    if (uris.isEmpty()) {
        finishPending({}, {});
        return;
    }
    const QUrl url(uris.first());
    finishPending(url.isLocalFile() ? url.toLocalFile() : uris.first(), {});
}

void PortalFilePicker::onPortalVanished() {
    if (m_pendingCallback)
        finishPending({}, QStringLiteral("Desktop file portal stopped answering."));
}

void PortalFilePicker::finishPending(const QString &path, const QString &error) {
    if (!m_activeRequestPath.isEmpty()) {
        QDBusConnection::sessionBus().disconnect(
            QString::fromLatin1(PortalService), m_activeRequestPath, QString::fromLatin1(RequestInterface),
            QStringLiteral("Response"), this, SLOT(onPortalResponse(uint, QVariantMap)));
        m_activeRequestPath.clear();
    }
    if (m_pendingCallback) {
        Callback cb = std::move(m_pendingCallback);
        m_pendingCallback = nullptr;
        cb(path, error);
    }
}

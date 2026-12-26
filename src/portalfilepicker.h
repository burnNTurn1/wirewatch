#pragma once

#include "filepicker.h"

#include <QDBusServiceWatcher>
#include <QString>

// Opens native Open/Save dialogs through xdg-desktop-portal over D-Bus.
// Watches the portal service so a crash or restart mid-dialog fails cleanly instead of hanging.
class PortalFilePicker : public FilePicker {
    Q_OBJECT

public:
    explicit PortalFilePicker(QObject *parent = nullptr);

    void openFile(const QString &title, const QString &filterName, const QStringList &patterns,
                  Callback done) override;
    void saveFile(const QString &title, const QString &suggestedName, const QString &filterName,
                  const QStringList &patterns, Callback done) override;

private slots:
    void onPortalResponse(uint response, const QVariantMap &results);
    void onPortalVanished();

private:
    void invokePortal(const QString &method, const QString &title, const QVariantMap &options, Callback done);
    void finishPending(const QString &path, const QString &error);

    QDBusServiceWatcher m_watcher;
    QString m_activeRequestPath;
    Callback m_pendingCallback;
};

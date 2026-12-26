#pragma once

#include <QObject>
#include <QString>
#include <QStringList>

#include <functional>

// Abstract file picker so tests can inject a fake and the app uses xdg-desktop-portal.
class FilePicker : public QObject {
    Q_OBJECT

public:
    using Callback = std::function<void(const QString &path, const QString &error)>;

    explicit FilePicker(QObject *parent = nullptr) : QObject(parent) {}
    ~FilePicker() override = default;

    virtual void openFile(const QString &title, const QString &filterName, const QStringList &patterns,
                          Callback done) = 0;
    virtual void saveFile(const QString &title, const QString &suggestedName, const QString &filterName,
                          const QStringList &patterns, Callback done) = 0;
};

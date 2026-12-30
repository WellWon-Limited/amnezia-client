// AVPN (macOS desktop only): the menu bar of the app - Tribe VPN, VPN, Окно, Помощь. What it shows is decided by
// core/serviceEngine/MacMenuState.h; what an item does goes through the screen's own path (Tribe/components/
// TribeMenuHost.qml) or the engine. Registered in cmake/avpn.cmake, created in coreController.cpp.
#pragma once

#include <QHash>
#include <QJsonObject>
#include <QMenuBar>
#include <QObject>
#include <QPointer>
#include <QTranslator>

class PageController;
class QAction;
class QQmlApplicationEngine;
class QQuickWindow;

namespace avpn {

class AvpnEngineQml;

// Qt builds «Services», «Hide», «Show All», «Quit» itself and takes their text from the translation context
// MAC_APPLICATION_MENU. This answers that context with our own strings, in the language of the app.
class TribeAppMenuTranslator : public QTranslator {
    Q_OBJECT
public:
    using QTranslator::QTranslator;
    void setTexts(const QHash<QByteArray, QString> &texts) { m_texts = texts; }
    bool isEmpty() const override { return m_texts.isEmpty(); }
    QString translate(const char *context, const char *source, const char *disambiguation, int n) const override;

private:
    QHash<QByteArray, QString> m_texts;
};

class TribeMenuBar : public QObject {
    Q_OBJECT
    // set by the screen (TribeMenuHost.qml): the bottom bar can be used now
    Q_PROPERTY(bool navReady READ navReady WRITE setNavReady NOTIFY navReadyChanged)
public:
    TribeMenuBar(AvpnEngineQml *engine, PageController *pages, QQmlApplicationEngine *qml, QObject *parent = nullptr);
    ~TribeMenuBar() override;

    bool navReady() const { return m_navReady; }
    void setNavReady(bool ready);

public slots:
    void retranslate(); // the app's language changed

signals:
    void navReadyChanged();
    // for the screen: "orb" | "servers" | "scanner" | "settings" | "support" | "update"
    void requested(const QString &action);

private:
    void build();
    void hookWindow(QObject *root);
    void scheduleUpdate();
    void update();
    void ask(const QString &action); // the person acts: the engine is told, the window is shown, then requested()
    void showWindow();

    QPointer<AvpnEngineQml> m_engine;
    QPointer<PageController> m_pages;
    QPointer<QQuickWindow> m_window;
    QMenuBar m_bar; // no parent: the application's one menu bar
    TribeAppMenuTranslator m_translator;
    bool m_navReady = false;
    bool m_updateQueued = false;

    QMenu *m_vpnMenu = nullptr, *m_windowMenu = nullptr, *m_helpMenu = nullptr;
    QAction *m_about = nullptr, *m_check = nullptr, *m_auto = nullptr, *m_settings = nullptr, *m_quit = nullptr;
    QAction *m_status = nullptr, *m_connection = nullptr, *m_servers = nullptr, *m_scanner = nullptr;
    QAction *m_open = nullptr, *m_minimize = nullptr, *m_close = nullptr;
    QAction *m_support = nullptr, *m_site = nullptr;
};

// TribeMenuNative.mm
void macShowAboutPanel(const QString &version, const QString &build);
// Qt keeps its own hidden settings item with Cmd+, in the application menu; AppKit then drops the key of ours.
void macReleaseSettingsKey();
void macRetitleStandardItems(const QString &services, const QString &hide, const QString &hideOthers, const QString &showAll);
// Development builds' test channel: the menu bar as AppKit holds it, and a press of one of its items.
QJsonObject macMenuDump();
bool macMenuPress(const QString &menu, const QString &item, QString *why);

} // namespace avpn

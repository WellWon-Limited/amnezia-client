// AVPN (macOS desktop only): see TribeMenuBar.h.
#include "TribeMenuBar.h"

#include "core/serviceEngine/AvpnEngineQml.h"
#include "core/serviceEngine/MacMenuState.h"
#include "ui/controllers/qml/pageController.h"

#include <QAction>
#include <QApplication>
#include <QDesktopServices>
#include <QMenu>
#include <QQmlApplicationEngine>
#include <QQuickWindow>
#include <QTimer>
#include <QUrl>

namespace avpn {

QString TribeAppMenuTranslator::translate(const char *context, const char *source, const char *, int) const
{
    return qstrcmp(context, "MAC_APPLICATION_MENU") == 0 ? m_texts.value(QByteArray(source)) : QString();
}

TribeMenuBar::TribeMenuBar(AvpnEngineQml *engine, PageController *pages, QQmlApplicationEngine *qml, QObject *parent)
    : QObject(parent), m_engine(engine), m_pages(pages)
{
    build();
    macReleaseSettingsKey();
    retranslate();
    QCoreApplication::installTranslator(&m_translator);

    connect(engine, &AvpnEngineQml::changed, this, &TribeMenuBar::scheduleUpdate);
    connect(engine, &AvpnEngineQml::autoUpdateChanged, this, &TribeMenuBar::scheduleUpdate);
    connect(engine, &AvpnEngineQml::selfUpdateChanged, this, &TribeMenuBar::scheduleUpdate);
    connect(engine, &AvpnEngineQml::updateCheckingChanged, this, &TribeMenuBar::scheduleUpdate);
    connect(engine, &AvpnEngineQml::scannerSwitchesChanged, this, &TribeMenuBar::scheduleUpdate);
    connect(qml, &QQmlApplicationEngine::objectCreated, this, [this](QObject *root) { hookWindow(root); });
}

TribeMenuBar::~TribeMenuBar()
{
    QCoreApplication::removeTranslator(&m_translator);
}

void TribeMenuBar::build()
{
    m_vpnMenu = m_bar.addMenu(QString());
    m_windowMenu = m_bar.addMenu(QString());
    m_helpMenu = m_bar.addMenu(QString());

    // Every role is named: Qt otherwise guesses one from the text («Settings…», «Quit…»).
    const auto add = [this](QMenu *menu, QAction::MenuRole role, auto slot, const QKeySequence &key = {}) {
        QAction *a = menu->addAction(QString());
        a->setMenuRole(role);
        a->setShortcut(key);
        connect(a, &QAction::triggered, this, slot);
        return a;
    };
    const auto separator = [](QMenu *menu, QAction::MenuRole role) { menu->addSeparator()->setMenuRole(role); };

    // The application menu. Items with a role leave the VPN menu for it, in this order. «Настройки…» is an ordinary
    // app item: Qt's own preferences place is above every app item, and the settings come after the updates here.
    m_about = add(m_vpnMenu, QAction::AboutRole, [this] {
        if (m_engine)
            macShowAboutPanel(m_engine->appVersion(), m_engine->appBuild());
    });
    m_check = add(m_vpnMenu, QAction::ApplicationSpecificRole, [this] {
        if (!m_engine)
            return;
        if (macMenuUpdateOffered(m_engine->updateState(), m_engine->newerAvailable())) {
            ask(QStringLiteral("update"));
            return;
        }
        showWindow(); // the answer is a notice in the window
        m_engine->checkForUpdates();
    });
    m_auto = add(m_vpnMenu, QAction::ApplicationSpecificRole, [this](bool on) {
        if (m_engine)
            m_engine->setAutoUpdate(on);
        scheduleUpdate();
    });
    m_auto->setCheckable(true);
    separator(m_vpnMenu, QAction::ApplicationSpecificRole);
    m_settings = add(m_vpnMenu, QAction::ApplicationSpecificRole, [this] { ask(QStringLiteral("settings")); },
                     QKeySequence(Qt::CTRL | Qt::Key_Comma));
    m_quit = add(m_vpnMenu, QAction::QuitRole, [] { qApp->quit(); }, // the tray's «Quit»
                 QKeySequence(Qt::CTRL | Qt::Key_Q));

    m_status = m_vpnMenu->addAction(QString());
    m_status->setMenuRole(QAction::NoRole);
    m_status->setEnabled(false);
    separator(m_vpnMenu, QAction::NoRole);
    m_connection = add(m_vpnMenu, QAction::NoRole, [this] { ask(QStringLiteral("orb")); });
    separator(m_vpnMenu, QAction::NoRole);
    m_servers = add(m_vpnMenu, QAction::NoRole, [this] { ask(QStringLiteral("servers")); });
    m_scanner = add(m_vpnMenu, QAction::NoRole, [this] { ask(QStringLiteral("scanner")); });

    m_open = add(m_windowMenu, QAction::NoRole, [this] { showWindow(); });
    separator(m_windowMenu, QAction::NoRole);
    m_minimize = add(m_windowMenu, QAction::NoRole, [this] {
        if (m_window)
            m_window->showMinimized(); // the window's yellow button
    }, QKeySequence(Qt::CTRL | Qt::Key_M));
    m_close = add(m_windowMenu, QAction::NoRole, [this] {
        if (m_pages)
            m_pages->closeWindow(); // the window's red button
    }, QKeySequence(Qt::CTRL | Qt::Key_W));

    m_support = add(m_helpMenu, QAction::NoRole, [this] { ask(QStringLiteral("support")); });
    m_site = add(m_helpMenu, QAction::NoRole, [] { QDesktopServices::openUrl(QUrl(QStringLiteral("https://tribevpn.com"))); });
}

void TribeMenuBar::retranslate()
{
    const QString hide = tr("Скрыть %1"), hideOthers = tr("Скрыть остальные"), showAll = tr("Показать все");
    const QString services = tr("Службы");
    m_translator.setTexts({{"About %1", tr("О программе %1")},
                           {"Preferences...", tr("Настройки…")},
                           {"Services", services},
                           {"Hide %1", hide},
                           {"Hide Others", hideOthers},
                           {"Show All", showAll},
                           {"Quit %1", tr("Завершить %1")}});
    const QString app = QStringLiteral("Tribe VPN");
    m_about->setText(tr("О программе %1").arg(app));
    m_quit->setText(tr("Завершить %1").arg(app));
    m_auto->setText(tr("Обновлять автоматически"));
    m_settings->setText(tr("Настройки…"));
    m_vpnMenu->setTitle(QStringLiteral("VPN"));
    m_windowMenu->setTitle(tr("Окно"));
    m_helpMenu->setTitle(tr("Помощь"));
    m_servers->setText(tr("Выбрать сервер…"));
    m_scanner->setText(tr("Сканер"));
    m_open->setText(tr("Открыть Tribe VPN"));
    m_minimize->setText(tr("Свернуть"));
    m_close->setText(tr("Закрыть"));
    m_support->setText(tr("Написать в поддержку"));
    m_site->setText(tr("Сайт Tribe VPN"));
    // Qt reads its context again only when it rebuilds the bar.
    macRetitleStandardItems(services, hide.arg(app), hideOthers, showAll);
    update();
}

void TribeMenuBar::hookWindow(QObject *root)
{
    auto *window = qobject_cast<QQuickWindow *>(root);
    if (!window || m_window)
        return;
    m_window = window;
    connect(window, &QWindow::visibilityChanged, this, &TribeMenuBar::scheduleUpdate);
    scheduleUpdate();
}

void TribeMenuBar::setNavReady(bool ready)
{
    if (m_navReady == ready)
        return;
    m_navReady = ready;
    emit navReadyChanged();
    scheduleUpdate();
}

// The engine says «changed» in bursts: one redraw for each.
void TribeMenuBar::scheduleUpdate()
{
    if (m_updateQueued)
        return;
    m_updateQueued = true;
    QTimer::singleShot(0, this, [this] {
        m_updateQueued = false;
        update();
    });
}

void TribeMenuBar::update()
{
    if (!m_engine)
        return;
    MacMenuInput in;
    in.connected = m_engine->state() == QLatin1String("connected");
    in.busy = m_engine->busy();
    in.stopping = m_engine->stopping();
    in.ownStopping = m_engine->ownStopping();
    in.waitingUplink = m_engine->waitingUplink();
    in.adopting = m_engine->adopting();
    in.verifying = m_engine->verifying();
    in.updateState = m_engine->updateState();
    in.newerAvailable = m_engine->newerAvailable();
    in.selfUpdateBusy = m_engine->selfUpdateBusy();
    in.updateChecking = m_engine->updateChecking();
    in.scannerEnabled = m_engine->scannerEnabled();
    in.navReady = m_navReady;
    in.windowShown = m_window && m_window->isVisible();
    in.windowMinimized = m_window && m_window->visibility() == QWindow::Minimized;
    const MacMenuState s = macMenuState(in);

    switch (s.status) {
    case MacMenuStatus::Connected: {
        const QString name = m_engine->currentNode().value(QStringLiteral("name")).toString();
        m_status->setText(name.isEmpty() ? tr("Подключено") : tr("Подключено: %1").arg(name));
        break;
    }
    case MacMenuStatus::Connecting: m_status->setText(tr("Подключение…")); break;
    case MacMenuStatus::Disconnecting: m_status->setText(tr("Отключение…")); break;
    case MacMenuStatus::Disconnected: m_status->setText(tr("Отключено")); break;
    }
    m_connection->setText(s.offersConnect ? tr("Подключить") : tr("Отключить"));
    m_connection->setEnabled(s.connectionEnabled);

    const QString target = m_engine->availableVersion();
    switch (s.update) {
    case MacMenuUpdate::Check: m_check->setText(tr("Проверить обновления…")); break;
    case MacMenuUpdate::Checking: m_check->setText(tr("Проверяем обновления…")); break;
    case MacMenuUpdate::Install: m_check->setText(tr("Обновить до %1").arg(target)); break;
    case MacMenuUpdate::Installing: m_check->setText(tr("Обновляем до %1").arg(m_engine->selfUpdateTarget())); break;
    }
    m_check->setEnabled(s.updateEnabled);
    m_auto->setChecked(m_engine->autoUpdate());

    m_settings->setEnabled(s.navEnabled);
    m_support->setEnabled(s.navEnabled);
    m_servers->setEnabled(s.serversEnabled);
    m_scanner->setEnabled(s.scannerEnabled);
    m_minimize->setEnabled(s.minimizeEnabled);
    m_close->setEnabled(s.closeEnabled);
}

void TribeMenuBar::ask(const QString &action)
{
    if (!m_engine)
        return;
    // The tap is a toggle: an item pressed for a state that has just changed must not do the opposite.
    if (action == QLatin1String("orb")) {
        const QString shown = m_connection->text();
        update();
        if (m_connection->text() != shown || !m_connection->isEnabled())
            return;
    }
    m_engine->notePersonPresent(); // a menu click is no input event of the window
    showWindow();
    emit requested(action);
}

void TribeMenuBar::showWindow()
{
    if (!m_window || !m_pages)
        return;
    if (!m_window->isVisible()) {
        emit m_pages->raiseMainWindow(); // the tray's «Show»; it would also undo a maximized window
        return;
    }
    if (m_window->windowStates() & Qt::WindowMinimized) // show() alone leaves a minimized window in the Dock
        m_window->setWindowStates(m_window->windowStates() & ~Qt::WindowMinimized);
    m_window->raise();
    m_window->requestActivate();
}

} // namespace avpn

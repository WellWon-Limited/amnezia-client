#include <windows.h>
#include <QApplication>
#include <QDebug>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QMouseEvent>
#include <QPointer>
#include <QPushButton>
#include <QTimer>
#include <cstdio>
#include <functional>

enum class ErrorCode { NoError, ApiCaptchaRequiredError, ApiSubscriptionExpiredError };

struct Run {
    QString name;
    QElapsedTimer clock;
    QStringList events;
    QString selected = "A";
    QStringList opened;
    bool stopped = false;
    bool passed = true;

    explicit Run(QString scenario) : name(std::move(scenario)) { clock.start(); }
    void record(const QString &event) {
        events << event;
        std::printf("%s +%lldms %s\n", qPrintable(name), static_cast<long long>(clock.elapsed()), qPrintable(event));
        std::fflush(stdout);
    }
    void check(bool ok, const QString &message) {
        if (!ok) {
            passed = false;
            record("FAIL " + message);
        }
    }
};

struct Button : QPushButton {
    Run &run;
    explicit Button(Run &run) : QPushButton(run.name), run(run) {}
    void mouseReleaseEvent(QMouseEvent *event) override {
        run.check(event->spontaneous() && event->button() == Qt::LeftButton, "expected spontaneous left release");
        run.record("mouse-release");
        QPushButton::mouseReleaseEvent(event);
    }
};

// Input goes through the Windows input stream. Only click if the fixture owns the point and foreground.
void clickForeground(HWND window, Run &run)
{
    RECT rect{};
    POINT pt{};
    bool located = GetClientRect(window, &rect);
    pt.x = (rect.left + rect.right) / 2;
    pt.y = (rect.top + rect.bottom) / 2;
    located = located && ClientToScreen(window, &pt);
    if (!located || GetForegroundWindow() != window || GetAncestor(WindowFromPoint(pt), GA_ROOT) != window) {
        run.check(false, QString("fixture lacks foreground or visible target, Win32 error %1").arg(GetLastError()));
        return;
    }
    if (!SetCursorPos(pt.x, pt.y)) {
        run.check(false, QString("SetCursorPos error %1").arg(GetLastError()));
        return;
    }
    POINT actual{};
    if (!GetCursorPos(&actual) || actual.x != pt.x || actual.y != pt.y ||
        GetAncestor(WindowFromPoint(actual), GA_ROOT) != window || GetForegroundWindow() != window) {
        run.check(false, "pointer or foreground changed before SendInput");
        return;
    }
    INPUT inputs[2]{};
    inputs[0].type = inputs[1].type = INPUT_MOUSE;
    inputs[0].mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    inputs[1].mi.dwFlags = MOUSEEVENTF_LEFTUP;
    const UINT sent = SendInput(2, inputs, sizeof(INPUT));
    run.check(sent == 2, QString("SendInput accepted %1 of 2, Win32 error %2").arg(sent).arg(GetLastError()));
    if (sent == 2) run.record("input-sent");
}

struct Servers : QObject {
    bool hasInstalledContainers(const QString &id) const { return id == "A"; }
    int indexOfServerId(const QString &id) const { return id == "A" || id == "B" ? 0 : -1; }
};
struct SubscriptionController {
    struct CaptchaInfo { QString captchaId, captchaImageBase64, hint; bool isRequired = false; };
    struct ProtocolData {};
    Run &run;
    HWND window;
    ErrorCode validateAndUpdateConfig(const QString &id, bool installed, CaptchaInfo *, ProtocolData *) {
        run.check(id == "A" && installed, "unexpected profile at gateway");
        run.record("gateway-enter");
        QEventLoop wait;
        if (run.name != "keep-A") {
            QTimer::singleShot(200, &wait, [this] { clickForeground(window, run); });
        }
        QTimer::singleShot(1000, &wait, &QEventLoop::quit);
        wait.exec(QEventLoop::ExcludeUserInputEvents);
        run.record("gateway-return");
        return ErrorCode::NoError;
    }
};
struct SubscriptionUiController : QObject {
    Servers *m_serversController;
    SubscriptionController *m_subscriptionController;
    SubscriptionUiController(Servers *servers, SubscriptionController *gateway)
        : m_serversController(servers), m_subscriptionController(gateway) {}
    enum class CaptchaFlow { Update };
    struct CaptchaState {
        CaptchaFlow flow{};
        bool fromValidateConfig{}, isConnectEvent{}, isPending{};
        QString serverId;
        SubscriptionController::ProtocolData updateProtocolData;
    } m_captchaState;
    void captchaRequired(const QString &, const QString &, const QString &) { qFatal("unexpected challenge"); }
    void configValidated(bool) { qFatal("unexpected manual signal"); }
    void subscriptionExpiredOnServer() { qFatal("unexpected expiry"); }
    void errorOccurred(ErrorCode) { qFatal("unexpected error"); }
    void validateConfigFor(const QString &, std::function<void(bool)>);
};
#include "validation.inc"

struct Engine : QObject {
    quint64 m_intentSerial = 0;
#include "intent.inc"
};
struct Ui : QObject {
    Run &run;
    explicit Ui(Run &run) : run(run) {}
    bool isConnected() const { return false; }
    bool isConnectionInProgress() const { return false; }
    void openConnectionTo(const QString &id) { run.opened << id; run.record("open-" + id); }
};
struct CoreSignalHandlers : QObject {
    int m_restoreRequest = 0;
    void chooseB() {
#include "cancel.inc"
        cancelRestore();
    }
    std::function<void(bool)> completion(Engine *engine, Servers *servers, Ui *ui) {
        const QString serverId = "A";
        const auto request = ++m_restoreRequest;
#include "restore.inc"
        return complete;
    }
};

bool scenario(const QString &name)
{
    Run run(name);
    Button button(run);
    button.setWindowFlags(Qt::Window | Qt::WindowStaysOnTopHint);
    button.resize(360, 140);
    button.show();
    button.raise();
    button.activateWindow();
    HWND hwnd = reinterpret_cast<HWND>(button.winId());
    SetForegroundWindow(hwnd);
    Servers servers;
    Engine engine;
    Ui connection(run);
    CoreSignalHandlers owner;
    SubscriptionController gateway{run, hwnd};
    SubscriptionUiController validation(&servers, &gateway);
    QEventLoop loop;
    QObject::connect(&button, &QPushButton::clicked, &loop, [&] {
        run.record("clicked");
        if (name == "stop") {
            ++engine.m_intentSerial;
            run.stopped = true;
        } else if (name == "choose-B") {
            owner.chooseB();
            run.selected = "B";
        } else {
            run.check(false, "unexpected click");
        }
    });
    QTimer::singleShot(450, &loop, [&] {
        auto apply = owner.completion(&engine, &servers, &connection);
        validation.validateConfigFor("A", [&, apply](bool valid) {
            run.record("completion");
            run.check(valid, "validation unsuccessful");
            apply(valid);
            QTimer::singleShot(150, &loop, &QEventLoop::quit);
        });
        run.record("validation-return");
    });
    QTimer::singleShot(6000, &loop, &QEventLoop::quit);
    loop.exec();
    QStringList expected{"gateway-enter"};
    if (name != "keep-A") expected << "input-sent";
    expected << "gateway-return" << "validation-return";
    if (name != "keep-A") expected << "mouse-release" << "clicked";
    expected << "completion";
    if (name == "keep-A") expected << "open-A";
    run.check(run.events == expected, "expected ordering " + expected.join(","));
    run.check(run.stopped == (name == "stop"), "wrong Stop state");
    run.check(run.selected == (name == "choose-B" ? "B" : "A"), "wrong selection");
    run.check(run.opened == (name == "keep-A" ? QStringList{"A"} : QStringList{}), "wrong restored profile");
    run.record(QString("result=%1 stopped=%2 selected=%3 opened=[%4]")
        .arg(run.passed ? "PASS" : "FAIL").arg(run.stopped).arg(run.selected, run.opened.join(",")));
    return run.passed;
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    std::printf("Qt %s platform %s Windows session %lu\n", qVersion(), qPrintable(app.platformName()), session);
    if (app.platformName() != "windows") return 2;
    bool pass = true;
    for (const QString &name : QStringList{"stop", "choose-B", "keep-A"}) {
        if (!scenario(name)) pass = false;
    }
    return pass ? 0 : 1;
}

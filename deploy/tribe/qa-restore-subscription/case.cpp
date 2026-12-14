
#include <functional>
#include <iostream>
#include <string>
#define Q_OS_WIN
#define emit
std::ostream &qWarning() { return std::cerr; }
struct QEventLoop { enum Mode { AllEvents }; };
struct QCoreApplication { static void processEvents(QEventLoop::Mode) {} };
struct QString : std::string {
  using std::string::string;
  bool isEmpty() const { return empty(); }
};
QString tr(const char *s) { return s; }
enum class ErrorCode { NoError, ApiCaptchaRequiredError, ApiSubscriptionExpiredError, Offline };
enum class CaptchaFlow { Update };
struct Servers { bool hasInstalledContainers(const QString &) { return true; } };
struct SubscriptionController {
  struct CaptchaInfo { bool isRequired = false; QString captchaId, captchaImageBase64, hint; };
  struct ProtocolData {};
  ErrorCode code;
  ErrorCode validateAndUpdateConfig(const QString &, bool, CaptchaInfo *info, ProtocolData *) { info->isRequired = code == ErrorCode::ApiCaptchaRequiredError; return code; }
};
struct SubscriptionUiController {
  Servers *m_serversController;
  SubscriptionController *m_subscriptionController;
  struct CaptchaState {
    CaptchaFlow flow{}; bool fromValidateConfig{},isConnectEvent{},isPending{};
    QString serverId; SubscriptionController::ProtocolData updateProtocolData;
    std::function<void(bool)> restoreCompletion;
  } m_captchaState;
  int errors{}, expires{}, configSignals{}, captchaPrompts{};
  void validateConfigFor(const QString &, std::function<void(bool)>);
  void captchaRequired(QString,QString,QString) { ++captchaPrompts; }
  void errorOccurred(ErrorCode) { ++errors; }
  void subscriptionExpiredOnServer() { ++expires; }
  void configValidated(bool) { ++configSignals; }
};
#include "handler.inc"

int main() {
  int mismatches = 0;
  for (auto code : {ErrorCode::Offline, ErrorCode::ApiSubscriptionExpiredError, ErrorCode::NoError, ErrorCode::ApiCaptchaRequiredError}) {
    for (bool restore : {false,true}) {
      Servers servers;
      SubscriptionController subscriptions{code};
      SubscriptionUiController ui{&servers, &subscriptions};
      int callbacks = 0;
      bool result = false;
      std::function<void(bool)> complete;
      if (restore) complete = [&](bool ok){ ++callbacks; result = ok; };
      ui.validateConfigFor("A", complete);
      bool ok = ui.errors == (!restore && code == ErrorCode::Offline)
             && ui.expires == (!restore && code == ErrorCode::ApiSubscriptionExpiredError)
             && ui.captchaPrompts == (!restore && code == ErrorCode::ApiCaptchaRequiredError)
             && ui.configSignals == !restore && callbacks == restore
             && (!restore || result == (code == ErrorCode::NoError));
      std::cout << (restore ? "restore" : "manual") << " input=" << (code == ErrorCode::Offline ? "offline" : code == ErrorCode::ApiSubscriptionExpiredError ? "expired" : code == ErrorCode::ApiCaptchaRequiredError ? "captcha" : "valid")
                << " error_signals=" << ui.errors << " expired_signals=" << ui.expires
                << " captcha_prompts=" << ui.captchaPrompts << " completions=" << callbacks << " accepted=" << ok << '\n';
      mismatches += !ok;
    }
  }
  return mismatches;
}

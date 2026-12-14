#include <algorithm>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#define AMNEZIA_DESKTOP
#define Q_OS_WIN
using QString = std::string;
struct QStringList : std::vector<QString> {
    QStringList &operator<<(const QString &s) { push_back(s); return *this; }
};
template<class T> using QSharedPointer = std::shared_ptr<T>;
struct QTimer {
    template<class P, class F> static void singleShot(int, P*, F f) { f(); }
};
static std::ostream &qCritical() { return std::cerr; }
namespace Vpn { enum class ConnectionState { Connected, Disconnected, Error }; }
namespace amnezia { enum class RouteMode { VpnOnlyForwardSites, VpnAllExceptSites }; }
using amnezia::RouteMode;
enum class DockerContainer { None, Xray, Awg, WireGuard };
namespace ContainerUtils { bool isAwgContainer(DockerContainer c) { return c == DockerContainer::Awg; } }
namespace configKey { enum Key { dns1, dns2, splitTunnelType }; }
namespace serverConfigUtils { enum class ConfigType { SelfHostedAdmin, SelfHostedUser, Native, AmneziaPremiumV2, AmneziaFreeV3, ExternalPremium, AmneziaPremiumV1, AmneziaFreeV2, Invalid }; }
struct Profile { DockerContainer defaultContainer; };
struct Servers {
    DockerContainer defaultType;
    QString defaultServerId() const { return "B"; }
    serverConfigUtils::ConfigType serverKind(const QString&) const { return serverConfigUtils::ConfigType::Native; }
    std::optional<Profile> nativeConfig(const QString&) const { return Profile{defaultType}; }
    std::optional<Profile> selfHostedAdminConfig(const QString&) const { return {}; }
    std::optional<Profile> selfHostedUserConfig(const QString&) const { return {}; }
    std::optional<Profile> apiV2Config(const QString&) const { return {}; }
};
struct Settings {
    bool isSitesSplitTunnelingEnabled() const { return true; }
    RouteMode routeMode() const { return RouteMode::VpnOnlyForwardSites; }
};
struct Config {
    struct Value { QString text; QString toString() const { return text; } int toInt() const { return int(RouteMode::VpnOnlyForwardSites); } };
    Value value(configKey::Key key) const { return {key==configKey::dns1 ? "192.0.2.53" : "192.0.2.54"}; }
};
struct Protocol {
    virtual ~Protocol() = default;
    QString vpnGateway() const { return "192.0.2.1"; }
    QString routeGateway() const { return "198.51.100.1"; }
};
struct XrayProtocol : Protocol {};
struct Handle {
    Protocol *ptr;
    Protocol *data() const { return ptr; }
    Protocol *operator->() const { return ptr; }
};
struct IpcInterfaceReplica {
    std::vector<std::pair<QString,QString>> routes;
    void resetIpStack() {}
    bool flushDns() const { return true; }
    bool clearSavedRoutes() const { return true; }
    void routeDeleteList(const QString &,const QStringList &) {}
    void routeAddList(const QString &gw,const QStringList &targets) {
        for(const auto &target:targets) routes.emplace_back(gw,target);
    }
};
template<class... Ts> void logIpcResult(Ts&&...) {}
struct VpnConnection {
    Servers *m_serversRepository;
    Settings *m_appSettingsRepository;
    DockerContainer m_connectContainer;
    Handle m_vpnProtocol;
    Config m_vpnConfiguration;
    QSharedPointer<IpcInterfaceReplica> ipc=std::make_shared<IpcInterfaceReplica>();
    template<class F> void withInterfaceNow(F callback) { callback(ipc); }
    QString remoteAddress() const { return "198.51.100.2"; }
    void addSitesRoutes(const QString &gw,RouteMode) { ipc->routeAddList(gw,QStringList()<<"192.0.2.9"); }
    void onConnectionStateChanged(Vpn::ConnectionState);
};
#include "handler.inc"
bool run(const char *label,DockerContainer actual,DockerContainer selected) {
    Protocol awg;
    XrayProtocol xray;
    Servers profiles{selected};
    Settings settings;
    VpnConnection vpn{&profiles,&settings,actual,{actual==DockerContainer::Xray ? &xray : &awg},{}};
    vpn.onConnectionStateChanged(Vpn::ConnectionState::Connected);
    const auto &routes=vpn.ipc->routes;
    auto requested=[&](const QString &ip) {
        return std::find(routes.begin(),routes.end(),std::make_pair(xray.vpnGateway(),ip))!=routes.end();
    };
    bool dns=requested("192.0.2.53") && requested("192.0.2.54");
    bool site=requested("192.0.2.9");
    bool expected=actual==DockerContainer::Xray;
    std::cout << label << ": DNS=" << dns << " selected-site=" << site << " expected=" << expected << std::endl;
    return dns==expected && site==expected;
}
int main() {
    bool same=run("Xray active, Xray selected",DockerContainer::Xray,DockerContainer::Xray);
    bool different=run("Xray active, AWG selected",DockerContainer::Xray,DockerContainer::Awg);
    bool inverse=run("AWG active, Xray selected",DockerContainer::Awg,DockerContainer::Xray);
    return same && different && inverse ? 0 : 1;
}

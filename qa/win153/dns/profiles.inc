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
    bool isSitesSplitTunnelingEnabled() const { return false; }
    RouteMode routeMode() const { return RouteMode::VpnOnlyForwardSites; }
};
struct Config {
    struct Value { QString text; QString toString() const { return text; } int toInt() const { return int(RouteMode::VpnOnlyForwardSites); } };
    Value value(configKey::Key key) const { return {key==configKey::dns1 ? "192.0.2.53" : "192.0.2.54"}; }
};

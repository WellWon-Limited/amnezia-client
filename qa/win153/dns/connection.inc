struct VpnConnection : QObject {
    Servers servers{DockerContainer::Xray};
    Settings settings;
    Servers *m_serversRepository = &servers;
    Settings *m_appSettingsRepository = &settings;
    DockerContainer m_connectContainer = DockerContainer::Xray;
    Handle m_vpnProtocol;
    Config m_vpnConfiguration;
    QString remoteAddress() const { return "198.51.100.2"; }
    void addSitesRoutes(const QString &, RouteMode) { ++ipc->unexpected; }
    void onConnectionStateChanged(Vpn::ConnectionState);
};

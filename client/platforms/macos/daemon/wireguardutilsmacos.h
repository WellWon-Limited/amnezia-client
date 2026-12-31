/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WIREGUARDUTILSMACOS_H
#define WIREGUARDUTILSMACOS_H

#include <QObject>
#include <QProcess>
#include <QTimer>

#include "daemon/wireguardutils.h"
#include "macosroutemonitor.h"
#include "macosfirewall.h"

class WireguardUtilsMacos final : public WireguardUtils {
  Q_OBJECT

 public:
  WireguardUtilsMacos(QObject* parent);
  ~WireguardUtilsMacos();

  bool interfaceExists() override {
    return m_tunnel.state() == QProcess::Running;
  }
  QString interfaceName() override { return m_ifname; }
  bool addInterface(const InterfaceConfig& config) override;
  bool deleteInterface() override;

  bool updatePeer(const InterfaceConfig& config) override;
  bool deletePeer(const InterfaceConfig& config) override;
  QList<PeerStatus> getPeerStatus() override;

  bool updateRoutePrefix(const IPAddress& prefix) override;
  bool deleteRoutePrefix(const IPAddress& prefix) override;

  bool addExclusionRoute(const IPAddress& prefix) override;
  bool deleteExclusionRoute(const IPAddress& prefix) override;

  bool excludeLocalNetworks(const QList<IPAddress>& lanAddressRanges) override;

  // AVPN (BUG-4 auto-heal): a new flow of the live session, handshake first (31.12.2026).
  bool rebindEndpointSocket() override;
  void networkMoved() override { renewSession("event"); }
  // AVPN (F9): the route monitor's physical default route (orphanwatchpolicy.h); -1 before the interface exists.
  int physicalUplinkState() override;

  void applyFirewallRules(FirewallParams& params);

 signals:
  void backendFailure();

 private slots:
  void tunnelStdoutReady();
  void tunnelErrorOccurred(QProcess::ProcessError error);

 private:
  QString uapiCommand(const QString& command);
  static int uapiErrno(const QString& command);
  QString waitForTunnelName(const QString& filename);
  // AVPN: гасит чужие VPN-туннели (utun, держащие дефолт-маршрут), кроме selfIfname,
  // чтобы при нашем подключении остался ровно один активный VPN.

  void renewSession(const char* why);
  void renewStep();

  QString m_peerMessage;  // the UAPI lines of the live peer, as updatePeer sent them
  QTimer m_renewTimer;
  int m_renewLeft = 0;
  qint64 m_handshakeKept = 0;  // the last handshake before a renewal, ms since epoch
  QString m_ifname;
  QProcess m_tunnel;
  MacosRouteMonitor* m_rtmonitor = nullptr;
};

#endif  // WIREGUARDUTILSMACOS_H

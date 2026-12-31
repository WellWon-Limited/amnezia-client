/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef DAEMON_H
#define DAEMON_H

#include <QDateTime>
#include <QTimer>

#include "daemon/daemonerrors.h"
#include "daemonerrors.h"
#include "dnsutils.h"
#include "interfaceconfig.h"
#include "orphanwatchpolicy.h"  // AVPN (F9)
#include "iputils.h"
#include "wireguardutils.h"

class Daemon : public QObject {
  Q_OBJECT

 public:
  enum Op {
    Up,
    Down,
    Switch,
  };

  explicit Daemon(QObject* parent);
  ~Daemon();

  static Daemon* instance();

  static bool parseConfig(const QJsonObject& obj, InterfaceConfig& config);

  virtual bool activate(const InterfaceConfig& config);
  virtual bool deactivate(bool emitSignals = true);
  virtual QJsonObject getStatus();

  // Callback before any Activating measure is done
  virtual void prepareActivation(const InterfaceConfig& config, int inetAdapterIndex = 0) {
      Q_UNUSED(config)  };
  virtual void activateSplitTunnel(const InterfaceConfig& config, int vpnAdapterIndex = 0) {
      Q_UNUSED(config)  };

  QString logs();
  void cleanLogs();

  // AVPN (BUG-4 auto-heal): публичный мост к WireguardUtils::rebindEndpointSocket (wgutils()
  // protected) — команда {"type":"rebind"} локального протокола зовёт его из соединения.
  bool rebindEndpointSocket() {
    return wgutils() ? wgutils()->rebindEndpointSocket() : false;
  }

  // AVPN (Scanner): the live tunnel's peer for the probe host (service/server/tribe_scan.cpp), so an
  // AmneziaWG mini-probe never targets the node of the live tunnel. false = no tunnel is up; true = one is,
  // with its peer public key (base64) and endpoint ("ip:port", "[ip6]:port") as configured.
  bool liveTunnelPeer(QString* publicKey, QString* endpoint) const;

  // AVPN (F8): the live session's server switch network_watch_windows (tribesessionflags.h); false without a session.
  bool sessionNetworkWatch() const;
  void networkMoved();  // AVPN (31.12.2026)
  bool sessionWithoutApp(InterfaceConfig* config) const;  // AVPN (31.12.2026): a session is up and no app is attached
  // AVPN (F8): the live session's server switch tunnel_crash_recover_windows; false without a session.
  bool sessionTunnelCrashRecover() const;

  // AVPN (F9): an app connection to the daemon opened (true) or closed (false) - DaemonLocalServerConnection. While
  // none is open the daemon watches the session itself (orphanwatchpolicy.h).
  void appAttached(bool attached);

 signals:
  void connected(const QString& pubkey);
  /**
   * Can be fired if a call to activate() was unsucessfull
   * and connected systems should rollback
   */
  void activationFailure();
  void disconnected();
  void backendFailure(DaemonError reason = DaemonError::ERROR_FATAL);

 private:
  bool maybeUpdateResolvers(const InterfaceConfig& config);
  bool addExclusionRoute(const IPAddress& address);
  bool delExclusionRoute(const IPAddress& address);

#ifdef Q_OS_WIN
  // AVPN win-fix (BUG-12, 2026-07-30): фоновый досев исключений RU-direct.
  // Синхронный посев ~8.6k исключений (маршруты + WFP-разрешения) держал event loop демона
  // ~19с внутри activate(), из-за чего handshake-поллер не успевал выдать `connected` и клиент
  // по своему сторожу слал deactivate. Теперь туннель поднимается сразу, а исключения
  // досеиваются порциями по таймеру. Windows-only: на прочих платформах путь не изменён.
  void startDeferredExclusions(const QStringList& addresses,
                               const QString& pubkey);
  void seedExclusionChunk();
  void cancelDeferredExclusions();

  QStringList m_deferredExclusions;
  QString m_deferredExclusionsPubkey;
  QTimer m_exclusionSeedTimer;
  bool m_exclusionBulkOpen = false;
#endif

 protected:
  virtual bool run(Op op, const InterfaceConfig& config) {
    Q_UNUSED(op);
    Q_UNUSED(config);
    return true;
  }
  virtual bool supportServerSwitching(const InterfaceConfig& config) const;
  virtual bool switchServer(const InterfaceConfig& config);
  virtual WireguardUtils* wgutils() const = 0;
  virtual bool supportIPUtils() const { return false; }
  virtual IPUtils* iputils() { return nullptr; }
  virtual DnsUtils* dnsutils() { return nullptr; }

  static bool parseStringList(const QJsonObject& obj, const QString& name,
                              QStringList& list);

  void checkHandshake();

  class ConnectionState {
   public:
    ConnectionState(){};
    ConnectionState(const InterfaceConfig& config) { m_config = config; }
    QDateTime m_date;
    InterfaceConfig m_config;
  };
  QMap<InterfaceConfig::HopType, ConnectionState> m_connections;
  QHash<IPAddress, int> m_excludedAddrSet;
  QTimer m_handshakeTimer;

  // AVPN (F9, orphanwatchpolicy.h)
  void orphanWatchTick();
  QTimer m_orphanTimer;
  avpn::OrphanWatchState m_orphanState;
  int m_attachedApps = 0;
  quint64 m_attachEpoch = 0;
};

namespace avpn {
// AVPN (F8): read by the service's network watcher (windowsnetworkwatcher.cpp) on the daemon's thread; false when no
// daemon or no session.
bool tribeDaemonSessionNetworkWatch();
// AVPN (F9): Daemon::appAttached when a daemon exists (a connection can outlive it at shutdown).
void tribeDaemonAppAttached(bool attached);
// AVPN (31.12.2026): the network moved under the service (another access point, a full wake) - WireguardUtils::networkMoved
// of a live AmneziaWG session; nothing without a daemon or a session.
void tribeDaemonNetworkMoved();
}  // namespace avpn

#endif  // DAEMON_H

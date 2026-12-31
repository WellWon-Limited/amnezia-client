/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "wireguardutilsmacos.h"

#include <errno.h>

#include <algorithm>  // AVPN (round mac-B): std::clamp
#include <net/route.h>

#include <QByteArray>
#include <QDeadlineTimer>  // AVPN (round mac-B): the UAPI waits
#include <QElapsedTimer>  // AVPN (round mac-B review M3): their measured length
#include <QDir>
#include <QFile>
#include <QLocalSocket>
#include <QTimer>

#include "leakdetector.h"
#include "logger.h"

#include "killswitch.h"

constexpr const int WG_TUN_PROC_TIMEOUT = 15000; // AVPN: было 5000 — мало для первого старта amneziawg-go под демоном (создание utun + проверка подписи) → таймаут → демон убивал процесс
// AVPN (волна-3): 15 с нужны только старту процесса/ожиданию имени utun; UAPI и остановка — свои
// короткие бюджеты (раньше 15 с на UAPI + 15+15 с terminate/kill = глухая блокировка потока демона до 30 с).
// AVPN (round mac-B review M3): every wait below blocks the daemon's only thread, which also serves the app's IPC and
// the Scanner's host. Measured on the test Mac (MacBook Air M2, macOS 26.6, 30 activations, the first one right after
// the service was reinstalled): amneziawg-go started in 4-6 ms, its interface named 105-109 ms after the start, UAPI
// set answered in <= 1 ms, no UAPI get >= 200 ms. Bounds: the name 2 s (~18x the worst seen), a UAPI command 1 s; the
// process start keeps 15 s for the cold first exec seen before (comment above) - the only long wait left, once per
// install. The waits journal "[tunnel wait] ..." lines (wireguardutilsmacos.cpp addInterface / uapiCommand / deleteInterface).
constexpr const int WG_TUN_NAME_TIMEOUT = 2000;
constexpr const int WG_UAPI_TIMEOUT = 1000;
constexpr const int WG_TUN_STOP_TIMEOUT = 3000;
constexpr const int WG_TUN_KILL_TIMEOUT = 2000;
// AVPN (31.12.2026), renewSession: the network needs a moment to settle (an access point change is a short radio gap,
// and several events come in a row); then a handshake that got no answer is repeated sooner than the engine's own 5 s.
constexpr const int WG_RENEW_SETTLE_MSEC = 300;
constexpr const int WG_RENEW_STEP_MSEC = 1500;
constexpr const int WG_RENEW_TRIES = 4;
constexpr const char* WG_RUNTIME_DIR = "/var/run/amneziawg"; // AVPN: ДОЛЖЕН совпадать с зашитым в amneziawg-go каталогом UAPI-сокета (/var/run/amneziawg), иначе waitForTunnelName не находит <ifname>.sock → таймаут. Изоляция от upstream сохраняется: у официальной Amnezia wireguard-go = /var/run/wireguard

namespace {
Logger logger("WireguardUtilsMacos");
Logger logwireguard("WireguardGo");
};  // namespace

WireguardUtilsMacos::WireguardUtilsMacos(QObject* parent)
    : WireguardUtils(parent), m_tunnel(this) {
  MZ_COUNT_CTOR(WireguardUtilsMacos);
  logger.debug() << "WireguardUtilsMacos created.";

  connect(&m_tunnel, SIGNAL(readyReadStandardOutput()), this,
          SLOT(tunnelStdoutReady()));
  connect(&m_tunnel, SIGNAL(errorOccurred(QProcess::ProcessError)), this,
          SLOT(tunnelErrorOccurred(QProcess::ProcessError)));
  // AVPN (31.12.2026): the end of amneziawg-go under a live session - a crash or an exit of its own. m_rtmonitor lives
  // from addInterface to deleteInterface, so a start that failed and a stop of ours report nothing.
  connect(&m_tunnel, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
          [this](int code, QProcess::ExitStatus status) {
            if (m_rtmonitor == nullptr) {
              return;
            }
            logger.error() << "the tunnel process ended under a live session: exit" << code << "crashed"
                           << (status == QProcess::CrashExit);
            emit backendFailure();
          });

  m_renewTimer.setSingleShot(true);
  connect(&m_renewTimer, &QTimer::timeout, this, &WireguardUtilsMacos::renewStep);
}

WireguardUtilsMacos::~WireguardUtilsMacos() {
  MZ_COUNT_DTOR(WireguardUtilsMacos);
  logger.debug() << "WireguardUtilsMacos destroyed.";
}

void WireguardUtilsMacos::tunnelStdoutReady() {
  for (;;) {
    QByteArray line = m_tunnel.readLine();
    if (line.length() <= 0) {
      break;
    }
    logwireguard.debug() << QString::fromUtf8(line);
  }
}

void WireguardUtilsMacos::tunnelErrorOccurred(QProcess::ProcessError error) {
  logger.warning() << "Tunnel process encountered an error:" << error;
}

bool WireguardUtilsMacos::addInterface(const InterfaceConfig& config) {
  Q_UNUSED(config);
  if (m_tunnel.state() != QProcess::NotRunning) {
    logger.warning() << "Unable to start: tunnel process already running";
    return false;
  }

  // AVPN (волна-3): displaceConflictingVpns удалён — за 3 месяца 0 срабатываний, от VPN, поднятого
  // ПОСЛЕ нас, не защищал, а `ifconfig down` чужого utun ломал чужие приложения. Защита теперь в
  // мониторе маршрутов (default только на физическом интерфейсе) и в pf (200.allowVPN — только свой utun).

  QDir wgRuntimeDir(WG_RUNTIME_DIR);
  if (!wgRuntimeDir.exists()) {
    wgRuntimeDir.mkpath(".");
  }

  QProcessEnvironment pe = QProcessEnvironment::systemEnvironment();
  QString wgNameFile = wgRuntimeDir.filePath(QString(WG_INTERFACE) + ".name");
  pe.insert("WG_TUN_NAME_FILE", wgNameFile);
#ifdef MZ_DEBUG
  pe.insert("LOG_LEVEL", "debug");
#endif
  m_tunnel.setProcessEnvironment(pe);

  // AVPN: вывод amneziawg-go идёт в stdout/stderr демона (→ StandardErrorPath лог).
  // Без этого pipe QProcess не вычитывается и может заполниться/подвесить процесс,
  // а ошибки wg-go были не видны. ForwardedChannels устраняет и deadlock, и слепоту.
  m_tunnel.setProcessChannelMode(QProcess::ForwardedChannels);

  QDir appPath(QCoreApplication::applicationDirPath());
  QStringList wgArgs = {"-f", "utun"};
  // AVPN (round mac-B review M3): how long the daemon's only thread waits for the tunnel process (journal line below)
  QElapsedTimer waitTimer;
  waitTimer.start();
  m_tunnel.start(appPath.filePath("amneziawg-go"), wgArgs);
  if (!m_tunnel.waitForStarted(WG_TUN_PROC_TIMEOUT)) {
    logger.error() << "Unable to start tunnel process due to timeout";
    m_tunnel.kill();
    return false;
  }
  const qint64 startedMs = waitTimer.elapsed();

  m_ifname = waitForTunnelName(wgNameFile);
  if (m_ifname.isNull()) {
    logger.error() << "Unable to read tunnel interface name";
    m_tunnel.kill();
    return false;
  }
  logger.debug() << "Created wireguard interface" << m_ifname;
  logger.info() << "[tunnel wait] process started" << startedMs << "ms, interface name" << waitTimer.elapsed() << "ms";

  // Start the routing table monitor.
  m_rtmonitor = new MacosRouteMonitor(m_ifname, this);
  connect(m_rtmonitor, &MacosRouteMonitor::uplinkChanged, this, [this]() { renewSession("uplink"); }, Qt::QueuedConnection);  // AVPN (31.12.2026)

  // Send a UAPI command to configure the interface
  QString message("set=1\n");
  QByteArray privateKey = QByteArray::fromBase64(config.m_privateKey.toUtf8());
  QTextStream out(&message);
  out << "private_key=" << QString(privateKey.toHex()) << "\n";
  out << "replace_peers=true\n";

  if (!config.m_junkPacketCount.isEmpty()) {
    out << "jc=" << config.m_junkPacketCount << "\n";
  }
  if (!config.m_junkPacketMinSize.isEmpty()) {
    out << "jmin=" << config.m_junkPacketMinSize << "\n";
  }
  if (!config.m_junkPacketMaxSize.isEmpty()) {
    out << "jmax=" << config.m_junkPacketMaxSize << "\n";
  }
  if (!config.m_initPacketJunkSize.isEmpty()) {
    out << "s1=" << config.m_initPacketJunkSize << "\n";
  }
  if (!config.m_responsePacketJunkSize.isEmpty()) {
    out << "s2=" << config.m_responsePacketJunkSize << "\n";
  }
  if (!config.m_cookieReplyPacketJunkSize.isEmpty()) {
    out << "s3=" << config.m_cookieReplyPacketJunkSize << "\n";
  }
  if (!config.m_transportPacketJunkSize.isEmpty()) {
    out << "s4=" << config.m_transportPacketJunkSize << "\n";
  }
  if (!config.m_initPacketMagicHeader.isEmpty()) {
    out << "h1=" << config.m_initPacketMagicHeader << "\n";
  }
  if (!config.m_responsePacketMagicHeader.isEmpty()) {
    out << "h2=" << config.m_responsePacketMagicHeader << "\n";
  }
  if (!config.m_underloadPacketMagicHeader.isEmpty()) {
    out << "h3=" << config.m_underloadPacketMagicHeader << "\n";
  }
  if (!config.m_transportPacketMagicHeader.isEmpty()) {
    out << "h4=" << config.m_transportPacketMagicHeader << "\n";
  }

  for (const QString& key : config.m_specialJunk.keys()) {
      out << key.toLower() << "=" << config.m_specialJunk.value(key) << "\n";
  }

  if (!config.m_headerProtectionKey.isEmpty()) {
    QByteArray headerProtectionKey =
        QByteArray::fromBase64(config.m_headerProtectionKey.toUtf8());
    out << "header_protection_key=" << QString(headerProtectionKey.toHex()) << "\n";
  }
  if (!config.m_contentPaddingAddition.isEmpty()) {
    out << "content_padding_addition=" << config.m_contentPaddingAddition << "\n";
  }
  if (!config.m_rekeyAfterTime.isEmpty()) {
    out << "rekey_after_time=" << config.m_rekeyAfterTime << "\n";
  }
  if (!config.m_rekeyTimeout.isEmpty()) {
    out << "rekey_timeout=" << config.m_rekeyTimeout << "\n";
  }
  if (!config.m_rejectAfterTime.isEmpty()) {
    out << "reject_after_time=" << config.m_rejectAfterTime << "\n";
  }
  if (!config.m_keepaliveTimeout.isEmpty()) {
    out << "keepalive_timeout=" << config.m_keepaliveTimeout << "\n";
  }
  if (!config.m_maxHandshakeAttempts.isEmpty()) {
    out << "max_handshake_attempts=" << config.m_maxHandshakeAttempts << "\n";
  }
  if (!config.m_randomTrailers.isEmpty()) {
    out << "random_trailers=" << InterfaceConfig::awgBoolToUapi(config.m_randomTrailers) << "\n";
  }
  if (!config.m_disableCookies.isEmpty()) {
    out << "disable_cookies=" << InterfaceConfig::awgBoolToUapi(config.m_disableCookies) << "\n";
  }

  int err = uapiErrno(uapiCommand(message));
  if (err != 0) {
    logger.error() << "Interface configuration failed:" << strerror(err);
  } else {
    if (config.m_killSwitchEnabled) {
      FirewallParams params { };
      params.dnsServers.append(config.m_primaryDnsServer);
      if (!config.m_secondaryDnsServer.isEmpty()) {
          params.dnsServers.append(config.m_secondaryDnsServer);
      }

      if (config.m_allowedIPAddressRanges.contains(IPAddress("0.0.0.0/0"))) {
          params.blockAll = true;
          if (config.m_excludedAddresses.size()) {
              params.allowNets = true;
              foreach (auto net, config.m_excludedAddresses) {
                  params.allowAddrs.append(net.toUtf8());
              }
          }
      } else {
          params.blockNets = true;
          foreach (auto net, config.m_allowedIPAddressRanges) {
              params.blockAddrs.append(net.toString());
          }
      }
      applyFirewallRules(params);
    }
  }
  return (err == 0);
}

bool WireguardUtilsMacos::deleteInterface() {
  m_renewTimer.stop();  // AVPN (31.12.2026)
  m_peerMessage.clear();
  m_handshakeKept = 0;
  if (m_rtmonitor) {
    delete m_rtmonitor;
    m_rtmonitor = nullptr;
  }

  // AVPN (31.12.2026): a process that has already died is no reason to skip what follows. Upstream returned here, so
  // after a crash of amneziawg-go the kill switch outlived its session and Stop left the Mac without any network.
  if (m_tunnel.state() != QProcess::NotRunning) {
    // Attempt to terminate gracefully.
    QElapsedTimer stopTimer; // AVPN (round mac-B review M3)
    stopTimer.start();
    m_tunnel.terminate();
    if (!m_tunnel.waitForFinished(WG_TUN_STOP_TIMEOUT)) {
      m_tunnel.kill();
      m_tunnel.waitForFinished(WG_TUN_KILL_TIMEOUT);
    }
    logger.info() << "[tunnel wait] process ended" << stopTimer.elapsed() << "ms";
  }

  // Garbage collect.
  QDir wgRuntimeDir(WG_RUNTIME_DIR);
  QFile::remove(wgRuntimeDir.filePath(QString(WG_INTERFACE) + ".name"));

  // double-check + ensure our firewall is installed and enabled
  KillSwitch::instance()->disableKillSwitch();

  return true;
}

// dummy implementations for now
bool WireguardUtilsMacos::updatePeer(const InterfaceConfig& config) {
  QByteArray publicKey =
      QByteArray::fromBase64(qPrintable(config.m_serverPublicKey));

  QByteArray pskKey = QByteArray::fromBase64(qPrintable(config.m_serverPskKey));

  logger.debug() << "Configuring peer" << config.m_serverPublicKey
                 << "via" << config.m_serverIpv4AddrIn;

  // Update/create the peer config
  QString message;  // AVPN (31.12.2026): the peer alone, "set=1" comes at the write - rebindEndpointSocket sends it again
  QTextStream out(&message);
  out << "public_key=" << QString(publicKey.toHex()) << "\n";
  if (!config.m_serverPskKey.isNull()) {
    out << "preshared_key=" << QString(pskKey.toHex()) << "\n";
  }
  if (!config.m_serverIpv4AddrIn.isNull()) {
    out << "endpoint=" << config.m_serverIpv4AddrIn << ":";
  } else if (!config.m_serverIpv6AddrIn.isNull()) {
    out << "endpoint=[" << config.m_serverIpv6AddrIn << "]:";
  } else {
    logger.warning() << "Failed to create peer with no endpoints";
    return false;
  }
  out << config.m_serverPort << "\n";

  out << "replace_allowed_ips=true\n";
  if (!config.m_persistentKeepalive.isEmpty()) {
    out << "persistent_keepalive_interval=" << config.m_persistentKeepalive << "\n";
  }
  for (const IPAddress& ip : config.m_allowedIPAddressRanges) {
    out << "allowed_ip=" << ip.toString() << "\n";
  }

  // Exclude the server address, except for multihop exit servers.
  if ((config.m_hopType != InterfaceConfig::MultiHopExit) &&
      (m_rtmonitor != nullptr)) {
    m_rtmonitor->addExclusionRoute(IPAddress(config.m_serverIpv4AddrIn));
    m_rtmonitor->addExclusionRoute(IPAddress(config.m_serverIpv6AddrIn));
  }

  out.flush();
  int err = uapiErrno(uapiCommand("set=1\n" + message));
  if (err != 0) {
    logger.error() << "Peer configuration failed:" << strerror(err);
  } else if (config.m_hopType != InterfaceConfig::MultiHopExit) {
    m_peerMessage = message;
    m_handshakeKept = 0;
  }
  return (err == 0);
}

bool WireguardUtilsMacos::deletePeer(const InterfaceConfig& config) {
  QByteArray publicKey =
      QByteArray::fromBase64(qPrintable(config.m_serverPublicKey));

  // Clear exclustion routes for this peer.
  if ((config.m_hopType != InterfaceConfig::MultiHopExit) &&
      (m_rtmonitor != nullptr)) {
    m_rtmonitor->deleteExclusionRoute(IPAddress(config.m_serverIpv4AddrIn));
    m_rtmonitor->deleteExclusionRoute(IPAddress(config.m_serverIpv6AddrIn));
  }

  QString message;
  QTextStream out(&message);
  out << "set=1\n";
  out << "public_key=" << QString(publicKey.toHex()) << "\n";
  out << "remove=true\n";

  int err = uapiErrno(uapiCommand(message));
  if (err != 0) {
    logger.error() << "Peer deletion failed:" << strerror(err);
  }
  return (err == 0);
}

// AVPN (BUG-4 auto-heal; order of 31.12.2026): a new flow of the live session - a new UDP socket on a new local port
// (listen_port=0 -> device.BindUpdate) and the peer set anew, so the first packet of that flow is a handshake. Until
// 31.12 only the socket was opened: its first packet was data under the old keys, and such a flow is cut after 12-25
// packets on Russian networks (measured on the iPhone, recipes/awg-apple "tribe.22 behaviour"). The interface, the
// routes, DNS and the kill switch are not touched; open connections of the programs live on.
void WireguardUtilsMacos::renewSession(const char* why) {
  if (m_peerMessage.isEmpty() || m_tunnel.state() != QProcess::Running) {
    return;
  }
  logger.info() << "[renew] the network moved under the session:" << why;
  m_renewLeft = WG_RENEW_TRIES;
  m_renewTimer.start(WG_RENEW_SETTLE_MSEC);
}

void WireguardUtilsMacos::renewStep() {
  if (m_renewLeft < WG_RENEW_TRIES) {
    for (const PeerStatus& peer : getPeerStatus()) {
      if (peer.m_handshake > m_handshakeKept) {  // later than everything the old flow had
        logger.info() << "[renew] a handshake on the new flow, try" << (WG_RENEW_TRIES - m_renewLeft);
        return;
      }
    }
  }
  if (m_renewLeft <= 0) {
    logger.warning() << "[renew] no handshake on the new flow - the app's own check decides";
    return;
  }
  --m_renewLeft;
  rebindEndpointSocket();
  m_renewTimer.start(WG_RENEW_STEP_MSEC);
}

// AVPN (F9, orphanwatchpolicy.h): 1 = the route monitor knows a physical default route, 0 = none, -1 = no monitor yet.
int WireguardUtilsMacos::physicalUplinkState() {
  if (m_rtmonitor == nullptr) {
    return -1;
  }
  return m_rtmonitor->hasDefaultRoute() ? 1 : 0;
}

bool WireguardUtilsMacos::rebindEndpointSocket() {
  if (m_tunnel.state() != QProcess::Running) {
    logger.warning() << "rebind: tunnel process is not running";
    return false;
  }
  if (m_peerMessage.isEmpty()) {
    logger.warning() << "rebind: no peer yet";
    return false;
  }
  // The peer set anew starts with no handshake at all; the last one of the session stays known until the next, or the
  // watch of a session without an app would take the renewal itself for a dead tunnel (orphanwatchpolicy.h).
  for (const PeerStatus& peer : getPeerStatus()) {
    m_handshakeKept = std::max(m_handshakeKept, peer.m_handshake);
  }
  // The old peer goes first: nothing under its keys leaves by the new socket.
  int err = uapiErrno(uapiCommand("set=1\nreplace_peers=true\nlisten_port=0\n" + m_peerMessage));
  if (err != 0) {
    logger.error() << "rebind: a new flow failed:" << strerror(err);
  } else {
    logger.info() << "rebind: a new flow, handshake first";
  }
  return (err == 0);
}

QList<WireguardUtils::PeerStatus> WireguardUtilsMacos::getPeerStatus() {
  QString reply = uapiCommand("get=1");
  PeerStatus status;
  QList<PeerStatus> peerList;
  for (const QString& line : reply.split('\n')) {
    int eq = line.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    QString name = line.left(eq);
    QString value = line.mid(eq + 1);

    if (name == "public_key") {
      if (!status.m_pubkey.isEmpty()) {
        peerList.append(status);
      }
      QByteArray pubkey = QByteArray::fromHex(value.toUtf8());
      status = PeerStatus(pubkey.toBase64());
    }

    if (name == "tx_bytes") {
      status.m_txBytes = value.toDouble();
    }
    if (name == "rx_bytes") {
      status.m_rxBytes = value.toDouble();
    }
    if (name == "last_handshake_time_sec") {
      status.m_handshake += value.toLongLong() * 1000;
    }
    if (name == "last_handshake_time_nsec") {
      status.m_handshake += value.toLongLong() / 1000000;
    }
  }
  if (!status.m_pubkey.isEmpty()) {
    peerList.append(status);
  }
  if (m_handshakeKept > 0) {  // AVPN (31.12.2026): see rebindEndpointSocket
    for (PeerStatus& peer : peerList) {
      peer.m_handshake = std::max(peer.m_handshake, m_handshakeKept);
    }
  }

  return peerList;
}

bool WireguardUtilsMacos::updateRoutePrefix(const IPAddress& prefix) {
  if (!m_rtmonitor) {
    return false;
  }
  if (prefix.prefixLength() > 0) {
    return m_rtmonitor->insertRoute(prefix);
  }

  // Ensure that we do not replace the default route.
  if (prefix.type() == QAbstractSocket::IPv4Protocol) {
    return m_rtmonitor->insertRoute(IPAddress("0.0.0.0/1")) &&
           m_rtmonitor->insertRoute(IPAddress("128.0.0.0/1"));
  }
  if (prefix.type() == QAbstractSocket::IPv6Protocol) {
    // AVPN (31.12.2026): the tunnel carries no IPv6 (CONNECT-INVARIANTS §24), so its route says so: connect() gets
    // ENETUNREACH. A pf block alone lies to the program - macOS returns a positive number from connect() with errno 0,
    // and Go takes the socket for connected: an IPv4 slower than its 300 ms fallback was replaced by a dead IPv6.
    return m_rtmonitor->insertRoute(IPAddress("::/1"), RTF_REJECT) &&
           m_rtmonitor->insertRoute(IPAddress("8000::/1"), RTF_REJECT);
  }

  return false;
}

bool WireguardUtilsMacos::deleteRoutePrefix(const IPAddress& prefix) {
  if (!m_rtmonitor) {
    return false;
  }

  if (prefix.prefixLength() > 0) {
    return m_rtmonitor->deleteRoute(prefix);
  }
  // Ensure that we do not replace the default route.
  if (prefix.type() == QAbstractSocket::IPv4Protocol) {
    return m_rtmonitor->deleteRoute(IPAddress("0.0.0.0/1")) &&
           m_rtmonitor->deleteRoute(IPAddress("128.0.0.0/1"));
  } else if (prefix.type() == QAbstractSocket::IPv6Protocol) {
    return m_rtmonitor->deleteRoute(IPAddress("::/1")) &&
           m_rtmonitor->deleteRoute(IPAddress("8000::/1"));
  } else {
    return false;
  }
}

bool WireguardUtilsMacos::addExclusionRoute(const IPAddress& prefix) {
  if (!m_rtmonitor) {
    return false;
  }
  return m_rtmonitor->addExclusionRoute(prefix);
}

bool WireguardUtilsMacos::deleteExclusionRoute(const IPAddress& prefix) {
  if (!m_rtmonitor) {
    return false;
  }
  return m_rtmonitor->deleteExclusionRoute(prefix);
}

bool WireguardUtilsMacos::excludeLocalNetworks(const QList<IPAddress>& routes) {
  if (!m_rtmonitor) {
    return false;
  }

  // Explicitly discard LAN traffic that makes its way into the tunnel. This
  // doesn't really exclude the LAN traffic, we just don't take any action to
  // overrule the routes of other interfaces.
  bool result = true;
  for (const auto& prefix : routes) {
    logger.error() << "Attempting to exclude:" << prefix.toString();
    if (!m_rtmonitor->insertRoute(prefix, RTF_IFSCOPE | RTF_REJECT)) {
      result = false;
    }
  }

  // TODO: A kill switch would be nice though :)
  return result;
}

// AVPN (round mac-B, test Mac 25.11.2026: six service crashes, SIGSEGV at 0x8 in QIODevice::readAll under
// DaemonLocalServerConnection::readData, during rapid AmneziaWG connect/stop). The waits below spun the daemon's event
// loop (upstream: QCoreApplication::processEvents) inside the client connection's readData -> parseCommand ->
// activate / status. A client that closed its socket meanwhile (Stop right after Connect: the app's controller is
// gone) had its connection deleted inside that loop (deleteLater on the socket's disconnected), and readData went on
// with freed memory. The waits block on the UAPI socket / the tunnel process instead (waitForReadyRead,
// waitForFinished) against a deadline - no event is dispatched inside a client's command, so a connection is
// destroyed only after its command returned. Bounded by WG_UAPI_TIMEOUT and WG_TUN_NAME_TIMEOUT (measured, see above).
QString WireguardUtilsMacos::uapiCommand(const QString& command) {
  QLocalSocket socket;
  QDeadlineTimer uapiDeadline(WG_UAPI_TIMEOUT);
  QDir wgRuntimeDir(WG_RUNTIME_DIR);
  QString wgSocketFile = wgRuntimeDir.filePath(m_ifname + ".sock");

  socket.connectToServer(wgSocketFile, QIODevice::ReadWrite);
  if (!socket.waitForConnected(WG_UAPI_TIMEOUT)) {
    logger.error() << "QLocalSocket::waitForConnected() failed:"
                   << socket.errorString();
    return QString();
  }

  // Send the message to the UAPI socket.
  QByteArray message = command.toLocal8Bit();
  while (!message.endsWith("\n\n")) {
    message.append('\n');
  }
  socket.write(message);
  socket.waitForBytesWritten(int(std::max<qint64>(1, uapiDeadline.remainingTime())));

  QElapsedTimer uapiTimer; // AVPN (round mac-B review M3): the wait's real length (journal: set commands, slow gets)
  uapiTimer.start();
  QByteArray reply;
  while (!reply.contains("\n\n")) {
    if (uapiDeadline.hasExpired()) {
      logger.error() << "UAPI command timed out";
      return QString();
    }
    socket.waitForReadyRead(int(std::clamp<qint64>(uapiDeadline.remainingTime(), 1, 100)));
    reply.append(socket.readAll());
    if (socket.state() != QLocalSocket::ConnectedState && socket.bytesAvailable() == 0 && !reply.contains("\n\n")) {
      logger.error() << "UAPI socket closed before the reply";
      return QString();
    }
  }

  if (!command.startsWith(QLatin1String("get=")) || uapiTimer.elapsed() >= 200)
    logger.info() << "[tunnel wait] uapi" << command.section(QLatin1Char('='), 0, 0) << uapiTimer.elapsed() << "ms";
  return QString::fromUtf8(reply).trimmed();
}

// static
int WireguardUtilsMacos::uapiErrno(const QString& reply) {
  for (const QString& line : reply.split("\n")) {
    int eq = line.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    if (line.left(eq) == "errno") {
      return line.mid(eq + 1).toInt();
    }
  }
  return EINVAL;
}

// AVPN (round mac-B): waits on the tunnel process (waitForFinished: returns at once when it exits), never in the event
// loop - see uapiCommand.
QString WireguardUtilsMacos::waitForTunnelName(const QString& filename) {
  QDeadlineTimer deadline(WG_TUN_NAME_TIMEOUT);

  QFile file(filename);
  while ((m_tunnel.state() == QProcess::Running) && !deadline.hasExpired()) {
    if (m_tunnel.waitForFinished(100)) {
      break;
    }
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
      continue;
    }
    QString ifname = QString::fromLocal8Bit(file.readLine()).trimmed();
    file.close();

    // Test-connect to the UAPI socket.
    QLocalSocket sock;
    QDir wgRuntimeDir(WG_RUNTIME_DIR);
    QString sockName = wgRuntimeDir.filePath(ifname + ".sock");
    sock.connectToServer(sockName, QIODevice::ReadWrite);
    if (sock.waitForConnected(100)) {
      return ifname;
    }
  }

  return QString();
}

void WireguardUtilsMacos::applyFirewallRules(FirewallParams& params)
{
  // AVPN (pf state ownership, macospfanchors.h): the kill-switch session of this tunnel - opened in
  // KillSwitch (closed by deleteInterface -> disableKillSwitch), every tribe/* anchor written by one call.
  // 200.allowVPN passes only this tunnel's utun (wave 3: the static file passed utun0-utun30, so traffic
  // routed into a foreign VPN was not caught). The AmneziaWG kill switch never passes the service's group
  // (400.allowPIA off): an earlier Xray session's pass is not inherited.
  params.allowPIA = false;
  KillSwitch::instance()->openTunnelSession(params, m_ifname);
}

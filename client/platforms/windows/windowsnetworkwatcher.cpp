/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "windowsnetworkwatcher.h"

#include <QNetworkInformation>
#include <QScopeGuard>

#include "leakdetector.h"
#include "logger.h"
#include "networkwatcherimpl.h"
#include "platforms/windows/windowsutils.h"
#include "daemon/daemon.h"  // AVPN (F8): avpn::tribeDaemonSessionNetworkWatch - the session's server switch

#pragma comment(lib, "Wlanapi.lib")
#pragma comment(lib, "windowsapp.lib")
#pragma comment(lib, "iphlpapi.lib")  // AVPN (F8)

namespace {
Logger logger("WindowsNetworkWatcher");
}

WindowsNetworkWatcher::WindowsNetworkWatcher(QObject* parent)
    : NetworkWatcherImpl(parent) {
  MZ_COUNT_CTOR(WindowsNetworkWatcher);
}

WindowsNetworkWatcher::~WindowsNetworkWatcher() {
  MZ_COUNT_DTOR(WindowsNetworkWatcher);

  if (m_routeNotify) {
    CancelMibChangeNotify2(m_routeNotify);  // AVPN (F8): waits for a callback in flight
    m_routeNotify = nullptr;
  }

  if (m_wlanHandle) {
    WlanCloseHandle(m_wlanHandle, nullptr);
  }
}

LRESULT WindowsNetworkWatcher::PowerWndProcCallback(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
  auto obj = reinterpret_cast<WindowsNetworkWatcher*>(GetWindowLongPtr(hwnd, GWLP_USERDATA));
  if (!obj){
    logger.debug() << "obj not casted";
    return DefWindowProc(hwnd, uMsg, wParam, lParam);
  }
  switch (uMsg) {
  case WM_POWERBROADCAST:
    obj->powerEvent(static_cast<unsigned int>(wParam));  // AVPN (F8): windowsnetworkpolicy.h powerEventWakes
    break;
  default:
    return DefWindowProc(hwnd, uMsg, wParam, lParam);
  }
  return 0;
}

void WindowsNetworkWatcher::initialize() {
  logger.debug() << "initialize";

  // AVPN (F8): the route watch and the power window do not depend on WLAN - a PC on a cable may have no WLAN service,
  // and before F8 it then had no wake signal at all. With the server switch off their events change nothing
  // (powerEvent keeps the rule before, including "no WLAN = no wake").
  startRouteWatch();
  createPowerWindow();

  DWORD negotiatedVersion;
  if (WlanOpenHandle(2, nullptr, &negotiatedVersion, &m_wlanHandle) !=
      ERROR_SUCCESS) {
    WindowsUtils::windowsLog("Failed to open the WLAN handle");
    return;
  }

  DWORD prefNotifSource;
  if (WlanRegisterNotification(m_wlanHandle, WLAN_NOTIFICATION_SOURCE_MSM,
                               true /* ignore duplicates */,
                               (WLAN_NOTIFICATION_CALLBACK)wlanCallback, this,
                               nullptr, &prefNotifSource) != ERROR_SUCCESS) {
    WindowsUtils::windowsLog("Failed to register a wlan callback");
    return;
  }
  m_wlanReady = true;

  logger.debug() << "callback registered";
}

// AVPN (F8): the power window of upstream, created whether or not WLAN is there (see initialize).
void WindowsNetworkWatcher::createPowerWindow() {
  const wchar_t* className = L"PowerMonitorClass";
  WNDCLASS wc = { 0 };
  wc.lpfnWndProc = &WindowsNetworkWatcher::PowerWndProcCallback;
  wc.hInstance = GetModuleHandle(NULL);
  wc.lpszClassName = className;
  wc.cbWndExtra = sizeof(WindowsNetworkWatcher*);

  if (!RegisterClass(&wc)) {
    logger.debug() << "Failed to register window class in createPowerMonitorWindow.";
    return;
  }

  HWND hwnd = CreateWindowEx(0, className, L"Power Monitor", 0, 0, 0, 0, 0, NULL, NULL, GetModuleHandle(NULL), static_cast<LPVOID>(this));
  if (!hwnd) {
    logger.debug() << "Failed to create window in createPowerMonitorWindow.";
    return;
  }
  SetWindowLongPtr(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));
}

// AVPN (F8, reliability audit 12.12.2026) ------------------------------------------------------------------------
namespace {
// Our own tunnel adapter (WireguardUtilsWindows::s_interfaceName()); also skipped as a virtual interface type.
const wchar_t* kOwnTunnelAlias = L"TribeVPN";

void CALLBACK routeChangeNotified(PVOID context, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE type) {
  Q_UNUSED(type);
  if (row && row->DestinationPrefix.PrefixLength != 0) {
    return;  // only default routes can move the physical default route
  }
  auto* watcher = static_cast<WindowsNetworkWatcher*>(context);
  QMetaObject::invokeMethod(watcher, [watcher]() { watcher->routeNotified(); }, Qt::QueuedConnection);
}
}  // namespace

void WindowsNetworkWatcher::startRouteWatch() {
  m_routeDebounce.setSingleShot(true);
  m_routeDebounce.setInterval(1500);  // a cable or adapter change comes as a burst of route events
  connect(&m_routeDebounce, &QTimer::timeout, this, [this]() { evaluateRoutes(); });
  const DWORD rc = NotifyRouteChange2(AF_INET, routeChangeNotified, this, FALSE, &m_routeNotify);
  if (rc != NO_ERROR) {
    logger.warning() << "NotifyRouteChange2 failed:" << rc;
    m_routeNotify = nullptr;
  }
}

void WindowsNetworkWatcher::routeNotified() { m_routeDebounce.start(); }

// AVPN (F8/F9): the physical default route key of this moment (windowsnetworkpolicy.h); "" = none.
QString avpn::windowsPhysicalDefaultRouteKey() {
  QList<avpn::DefaultRouteRow> rows;
  PMIB_IPFORWARD_TABLE2 table = nullptr;
  if (GetIpForwardTable2(AF_INET, &table) == NO_ERROR && table) {
    for (ULONG i = 0; i < table->NumEntries; ++i) {
      const MIB_IPFORWARD_ROW2& r = table->Table[i];
      if (r.DestinationPrefix.PrefixLength != 0) {
        continue;
      }
      avpn::DefaultRouteRow row;
      row.luid = r.InterfaceLuid.Value;
      MIB_IF_ROW2 ifRow = {};
      ifRow.InterfaceLuid = r.InterfaceLuid;
      if (GetIfEntry2(&ifRow) == NO_ERROR) {
        row.ifType = ifRow.Type;
        row.interfaceUp = ifRow.OperStatus == IfOperStatusUp;
      } else {
        row.interfaceUp = false;
      }
      MIB_IPINTERFACE_ROW ipRow;
      InitializeIpInterfaceEntry(&ipRow);
      ipRow.Family = AF_INET;
      ipRow.InterfaceLuid = r.InterfaceLuid;
      const ULONG ifMetric = GetIpInterfaceEntry(&ipRow) == NO_ERROR ? ipRow.Metric : 0;
      row.metric = r.Metric + ifMetric;
      char hop[INET_ADDRSTRLEN] = {0};
      InetNtopA(AF_INET, &r.NextHop.Ipv4.sin_addr, hop, sizeof(hop));
      row.nextHop = QString::fromLatin1(hop);
      rows << row;
    }
    FreeMibTable(table);
  }
  NET_LUID own = {};
  const quint64 ownLuid =
      ConvertInterfaceAliasToLuid(kOwnTunnelAlias, &own) == NO_ERROR ? own.Value : 0;
  return avpn::physicalDefaultRouteKey(rows, ownLuid);
}

void WindowsNetworkWatcher::evaluateRoutes() {
  if (!avpn::tribeDaemonSessionNetworkWatch()) {
    m_routeWatch = avpn::RouteWatchState{};  // off or no session: the next session starts from a fresh baseline
    return;
  }
  const QString key = avpn::windowsPhysicalDefaultRouteKey();
  if (avpn::routeWatchObserve(m_routeWatch, key)) {
    logger.info() << "physical default route changed - network change";
    emit networkChanged(QStringLiteral("route:") + key);
  }
}

void WindowsNetworkWatcher::powerEvent(unsigned int event) {
  const bool paired = avpn::tribeDaemonSessionNetworkWatch();
  if (!paired && !m_wlanReady) {
    return;  // before F8 the power window existed only with WLAN registered
  }
  if (avpn::powerEventWakes(m_power, event, paired)) {
    logger.info() << "resume from sleep, event" << event << "paired" << paired;
    emit wakeup();
  }
}

// static
void WindowsNetworkWatcher::wlanCallback(PWLAN_NOTIFICATION_DATA data,
                                         PVOID context) {
  logger.debug() << "Callback";

  WindowsNetworkWatcher* that = static_cast<WindowsNetworkWatcher*>(context);
  Q_ASSERT(that);

  that->processWlan(data);
}

void WindowsNetworkWatcher::processWlan(PWLAN_NOTIFICATION_DATA data) {
  logger.debug() << "Processing wlan data";

  if (!isActive()) {
    logger.debug() << "The watcher is off";
    return;
  }

  if (data->NotificationSource != WLAN_NOTIFICATION_SOURCE_MSM) {
    logger.debug() << "The wlan source is not MSM";
    return;
  }

  if (data->NotificationCode != wlan_notification_msm_connected) {
    logger.debug() << "Wlan unprocessed code: " << data->NotificationCode;
    return;
  }

  PWLAN_CONNECTION_ATTRIBUTES connectionInfo = nullptr;
  DWORD connectionInfoSize = sizeof(WLAN_CONNECTION_ATTRIBUTES);
  WLAN_OPCODE_VALUE_TYPE opCode = wlan_opcode_value_type_invalid;

  DWORD result = WlanQueryInterface(
      m_wlanHandle, &data->InterfaceGuid, wlan_intf_opcode_current_connection,
      nullptr, &connectionInfoSize, (PVOID*)&connectionInfo, &opCode);
  if (result != ERROR_SUCCESS) {
    WindowsUtils::windowsLog("Failed to query the interface");
    return;
  }

  auto guard = qScopeGuard([&] { WlanFreeMemory(connectionInfo); });

  QString bssid;
  for (size_t i = 0;
       i < sizeof(connectionInfo->wlanAssociationAttributes.dot11Bssid); ++i) {
    if (i == 5) {
      bssid.append(QString::asprintf(
          "%.2X\n", connectionInfo->wlanAssociationAttributes.dot11Bssid[i]));
    } else {
      bssid.append(QString::asprintf(
          "%.2X-", connectionInfo->wlanAssociationAttributes.dot11Bssid[i]));
    }
  }
  if (bssid != m_lastBSSID) {
    emit networkChanged(bssid);
    m_lastBSSID = bssid;
  }

  if (connectionInfo->wlanSecurityAttributes.dot11AuthAlgorithm !=
          DOT11_AUTH_ALGO_80211_OPEN &&
      connectionInfo->wlanSecurityAttributes.dot11CipherAlgorithm !=
          DOT11_CIPHER_ALGO_WEP &&
      connectionInfo->wlanSecurityAttributes.dot11CipherAlgorithm !=
          DOT11_CIPHER_ALGO_WEP40 &&
      connectionInfo->wlanSecurityAttributes.dot11CipherAlgorithm !=
          DOT11_CIPHER_ALGO_WEP104) {
    logger.debug() << "The network is secure enough";
    return;
  }

  QString ssid;
  for (size_t i = 0;
       i < connectionInfo->wlanAssociationAttributes.dot11Ssid.uSSIDLength;
       ++i) {
    ssid.append(QString::asprintf(
        "%c",
        (char)connectionInfo->wlanAssociationAttributes.dot11Ssid.ucSSID[i]));
  }

  logger.debug() << "Unsecure network:" << logger.sensitive(ssid)
                 << "id:" << logger.sensitive(bssid);
  emit unsecuredNetwork(ssid, bssid);
}

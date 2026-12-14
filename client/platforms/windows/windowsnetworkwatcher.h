/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef WINDOWSNETWORKWATCHER_H
#define WINDOWSNETWORKWATCHER_H

// AVPN (F8): the IP Helper headers come before windows.h (the same order as daemon/windowsroutemonitor.h).
#include <WS2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <wlanapi.h>

#include <QTimer>

#include "networkwatcherimpl.h"
#include "windowsnetworkpolicy.h"

class WindowsNetworkWatcher final : public NetworkWatcherImpl {
 public:
  WindowsNetworkWatcher(QObject* parent);
  ~WindowsNetworkWatcher();

  void initialize() override;

  // AVPN (F8): a default-route event of the IP Helper callback, marshalled to this object's thread (debounced).
  void routeNotified();

 private:
  static void wlanCallback(PWLAN_NOTIFICATION_DATA data, PVOID context);
  static LRESULT PowerWndProcCallback(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);

  void processWlan(PWLAN_NOTIFICATION_DATA data);

  // AVPN (F8, windowsnetworkpolicy.h): the physical default route and paired sleep/resume, in force only while the
  // live session carries the server switch network_watch_windows (avpn::tribeDaemonSessionNetworkWatch).
  void startRouteWatch();
  void createPowerWindow();
  void evaluateRoutes();
  void powerEvent(unsigned int event);

 private:
  // The handle is set during the initialization. Windows calls processWlan()
  // to inform about network changes.
  HANDLE m_wlanHandle = nullptr;
  QString m_lastBSSID;

  // AVPN (F8)
  bool m_wlanReady = false;   // the WLAN callback is registered (before F8 the power window existed only then)
  HANDLE m_routeNotify = nullptr;
  HANDLE m_ifaceNotify = nullptr;  // interface link/metric changes feed the same debounce
  QTimer m_routeDebounce;
  avpn::RouteWatchState m_routeWatch;
  avpn::PowerPairState m_power;
};

#endif  // WINDOWSNETWORKWATCHER_H

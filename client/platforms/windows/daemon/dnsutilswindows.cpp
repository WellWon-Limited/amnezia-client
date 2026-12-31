/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

// AVPN: Tribe for Windows 7 (AVPN_WIN7) compiles with _WIN32_WINNT=0x0601 so a Windows 8+ API fails at compile
// time. This file needs the Windows 10 declarations of SetInterfaceDnsSettings / DNS_INTERFACE_SETTINGS: it
// resolves the function with GetProcAddress (below) and uses it only when present - on Windows 7 it stays null
// and the netsh path runs - so here alone the newer SDK declarations are allowed.
#if defined(AVPN_WIN7)
#undef _WIN32_WINNT
#undef WINVER
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#define NTDDI_VERSION 0x0A00000A  // NTDDI_WIN10_FE: DNS_INTERFACE_SETTINGS
#endif

#include "dnsutilswindows.h"

#include <WS2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winsock2.h>
#include <ws2ipdef.h>

#include <QProcess>
#include <QTextStream>

#include "leakdetector.h"
#include "logger.h"

constexpr uint32_t WINDOWS_NETSH_TIMEOUT_MSEC = 2000;

namespace {
Logger logger("DnsUtilsWindows");
}

DnsUtilsWindows::DnsUtilsWindows(QObject* parent) : DnsUtils(parent) {
  MZ_COUNT_CTOR(DnsUtilsWindows);
  logger.debug() << "DnsUtilsWindows created.";

  typedef DWORD WindowsSetDnsCallType(GUID, const void*);
  HMODULE library = LoadLibrary(TEXT("iphlpapi.dll"));
  if (library) {
    m_setInterfaceDnsSettingsProcAddr = (WindowsSetDnsCallType*)GetProcAddress(
        library, "SetInterfaceDnsSettings");
  }
}

DnsUtilsWindows::~DnsUtilsWindows() {
  MZ_COUNT_DTOR(DnsUtilsWindows);
  restoreResolvers();
  logger.debug() << "DnsUtilsWindows destroyed.";
}

bool DnsUtilsWindows::updateResolvers(const QString& ifname,
                                      const QList<QHostAddress>& resolvers) {
  MIB_IF_ROW2 entry;
  if (ConvertInterfaceAliasToLuid((wchar_t*)ifname.utf16(),
                                  &entry.InterfaceLuid) != 0) {
    logger.error() << "Failed to resolve LUID for" << ifname;
    return false;
  }
  if (GetIfEntry2(&entry) != NO_ERROR) {
    logger.error() << "Failed to resolve interface for" << ifname;
    return false;
  }
  m_luid = entry.InterfaceLuid.Value;
  preferInterface();  // AVPN (31.12.2026)

  logger.debug() << "Configuring DNS for" << ifname;
  if (m_setInterfaceDnsSettingsProcAddr == nullptr) {
    return updateResolversNetsh(entry.InterfaceIndex, resolvers);
  }
  return updateResolversWin32(entry.InterfaceGuid, resolvers);
}

// AVPN (31.12.2026): the tunnel's adapter comes first. Windows gives it the automatic metric 5; a network card (or another
// virtual adapter) with the same metric is then asked for every name beside it, our kill switch blocks its resolver, and
// Windows waits for that answer: 8-12 s for each site on a clean Windows Server, 0.1-0.2 s as soon as the tunnel's metric
// is lower (measured over AmneziaWG and Xray alike). WireGuard for Windows sets 0 for the same reason. Here, because
// both transports pass here and before their routes, whose metrics are counted from this one. The adapter is gone with
// the session, so there is nothing to put back.
void DnsUtilsWindows::preferInterface() {
  for (ADDRESS_FAMILY family : {AF_INET, AF_INET6}) {
    MIB_IPINTERFACE_ROW row;
    InitializeIpInterfaceEntry(&row);
    row.Family = family;
    row.InterfaceLuid.Value = m_luid;
    DWORD result = GetIpInterfaceEntry(&row);
    if (result == NO_ERROR && (row.UseAutomaticMetric || row.Metric != 0)) {
      if (family == AF_INET) {
        row.SitePrefixLength = 0;  // Windows refuses the row it returned for IPv4 otherwise
      }
      row.UseAutomaticMetric = FALSE;
      row.Metric = 0;
      result = SetIpInterfaceEntry(&row);
    }
    if (result != NO_ERROR && family == AF_INET) {
      logger.error() << "Failed to put the tunnel's adapter first:" << result;
    }
  }
}

bool DnsUtilsWindows::updateResolversWin32(
    GUID guid, const QList<QHostAddress>& resolvers) {
  QStringList v4resolvers;
  QStringList v6resolvers;
  for (const QHostAddress& addr : resolvers) {
    if (addr.protocol() == QAbstractSocket::IPv4Protocol) {
      v4resolvers.append(addr.toString());
    }
    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
      v6resolvers.append(addr.toString());
    }
  }

  DNS_INTERFACE_SETTINGS settings;
  settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
  settings.Flags = DNS_SETTING_NAMESERVER | DNS_SETTING_SEARCHLIST;
  settings.Domain = nullptr;
  settings.NameServer = nullptr;
  settings.SearchList = (wchar_t*)L".";
  settings.RegistrationEnabled = false;
  settings.RegisterAdapterName = false;
  settings.EnableLLMNR = false;
  settings.QueryAdapterName = false;
  settings.ProfileNameServer = nullptr;

  // Configure nameservers for IPv4
  QString v4resolverstring = v4resolvers.join(",");
  settings.NameServer = (wchar_t*)v4resolverstring.utf16();
  DWORD v4result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);
  if (v4result != NO_ERROR) {
    logger.error() << "Failed to configure IPv4 resolvers:" << v4result;
  }

  // Configure nameservers for IPv6
  QString v6resolverstring = v6resolvers.join(",");
  settings.Flags |= DNS_SETTING_IPV6;
  settings.NameServer = (wchar_t*)v6resolverstring.utf16();
  DWORD v6result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);
  if (v6result != NO_ERROR) {
    logger.error() << "Failed to configure IPv6 resolvers" << v6result;
  }

  return ((v4result == NO_ERROR) && (v6result == NO_ERROR));
}

constexpr const char* netshFlushTemplate =
    "interface %1 set dnsservers name=%2 address=none valdiate=no "
    "register=both\r\n";
constexpr const char* netshAddTemplate =
    "interface %1 add dnsservers name=%2 address=%3 validate=no\r\n";

bool DnsUtilsWindows::updateResolversNetsh(
    int ifindex, const QList<QHostAddress>& resolvers) {
  QProcess netsh;
  netsh.setProgram("netsh");
  netsh.start();
  if (!netsh.waitForStarted(WINDOWS_NETSH_TIMEOUT_MSEC)) {
    logger.error() << "Failed to start netsh";
    return false;
  }

  QTextStream cmdstream(&netsh);

  // Flush DNS servers
  QString v4flush = QString(netshFlushTemplate).arg("ipv4").arg(ifindex);
  QString v6flush = QString(netshFlushTemplate).arg("ipv6").arg(ifindex);
  logger.debug() << "netsh write:" << v4flush.trimmed();
  cmdstream << v4flush;
  logger.debug() << "netsh write:" << v6flush.trimmed();
  cmdstream << v6flush;

  // Add new DNS servers
  for (const QHostAddress& addr : resolvers) {
    const char* family = "ipv4";
    if (addr.protocol() == QAbstractSocket::IPv6Protocol) {
      family = "ipv6";
    }
    QString nsAddr = addr.toString();
    QString nsCommand =
        QString(netshAddTemplate).arg(family).arg(ifindex).arg(nsAddr);
    logger.debug() << "netsh write:" << nsCommand.trimmed();
    cmdstream << nsCommand;
  }

  // Exit and cleanup netsh
  cmdstream << "exit\r\n";
  cmdstream.flush();
  if (!netsh.waitForFinished(WINDOWS_NETSH_TIMEOUT_MSEC)) {
    logger.error() << "Failed to exit netsh";
    return false;
  }

  return netsh.exitCode() == 0;
}

bool DnsUtilsWindows::restoreResolvers() {
  if (m_luid == 0) {
    // If the DNS hasn't been configured, there is nothing to restore.
    return true;
  }

  MIB_IF_ROW2 entry;
  DWORD error;
  entry.InterfaceLuid.Value = m_luid;
  error = GetIfEntry2(&entry);
  if (error == ERROR_FILE_NOT_FOUND) {
    // If the interface no longer exists, there is nothing to restore.
    return true;
  }
  if (error != NO_ERROR) {
    logger.error() << "Failed to resolve interface entry:" << error;
    return false;
  }

  QList<QHostAddress> empty;
  if (m_setInterfaceDnsSettingsProcAddr == nullptr) {
    return updateResolversNetsh(entry.InterfaceIndex, empty);
  }
  return updateResolversWin32(entry.InterfaceGuid, empty);
}

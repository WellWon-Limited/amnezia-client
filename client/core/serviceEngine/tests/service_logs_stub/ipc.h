#ifndef IPC_H
#define IPC_H
// Test stand-in for ipc/ipc.h (service_logs_watch_check): the real one names the socket of the installed service.
// Here every url is a private socket in the test's own directory (AVPN_TEST_SOCKET).
#include <QString>
namespace amnezia {
inline QString getIpcServiceUrl() { return qEnvironmentVariable("AVPN_TEST_SOCKET"); }
inline QString getIpcProcessUrl(int pid) { return getIpcServiceUrl() + QString::number(pid); }
}
#endif

// CI-only probe for the Windows 7 line (deploy/win7/tlscheck/CMakeLists.txt). Exit 0 only when the active TLS
// backend is OpenSSL, the OpenSSL library loads and a TLS handshake with the given host succeeds.
#include <QCoreApplication>
#include <QSslSocket>
#include <QSslCipher>
#include <cstdio>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const QString host = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("example.com");
    std::printf("backends: %s\n", qPrintable(QSslSocket::availableBackends().join(QStringLiteral(", "))));
    std::printf("active backend: %s\n", qPrintable(QSslSocket::activeBackend()));
    std::printf("supportsSsl: %d, library: %s\n", int(QSslSocket::supportsSsl()),
                qPrintable(QSslSocket::sslLibraryVersionString()));
    if (QSslSocket::activeBackend() != QStringLiteral("openssl") || !QSslSocket::supportsSsl())
        return 2;
    QSslSocket s;
    s.connectToHostEncrypted(host, 443);
    if (!s.waitForEncrypted(20000)) {
        std::printf("handshake with %s failed: %s\n", qPrintable(host), qPrintable(s.errorString()));
        return 3;
    }
    std::printf("handshake with %s: %s, cipher %s\n", qPrintable(host),
                s.sessionProtocol() == QSsl::TlsV1_3 ? "TLS 1.3" : s.sessionProtocol() == QSsl::TlsV1_2 ? "TLS 1.2" : "older",
                qPrintable(s.sessionCipher().name()));
    return 0;
}

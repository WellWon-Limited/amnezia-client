#pragma once

// AVPN: owns libssh's process-wide state for the GUI process on Windows. Declared before the application object in
// main(), so ssh_finalize runs only after the application is destroyed, and with it CoreController, which joins the
// update-restore SSH workers. Finalizing on aboutToQuit ran while such a worker could still use SSH (Windows owner
// session, review of the restore after update). Every return of main() after the scope's creation is covered.
class SshLibraryScope
{
public:
    using Call = int (*)();

    SshLibraryScope(Call init, Call finalize) : m_init(init), m_finalize(finalize) {}
    SshLibraryScope(const SshLibraryScope &) = delete;
    SshLibraryScope &operator=(const SshLibraryScope &) = delete;

    ~SshLibraryScope()
    {
        if (m_initialized)
            m_finalize();
    }

    void init()
    {
        if (m_initialized)
            return;
        m_init();
        m_initialized = true;
    }

private:
    Call m_init;
    Call m_finalize;
    bool m_initialized = false;
};

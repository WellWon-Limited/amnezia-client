// AVPN: libssh is finalized only after the application object, whose CoreController joins the update-restore
// SSH workers, is destroyed (Windows owner session, review of the restore after update). Uses the real scope type.
#include "../../utils/selfhosted/sshLibraryScope.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

static int failures_ = 0;
#define EXPECT(cond) do { if (!(cond)) { std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++failures_; } } while (0)

static std::vector<std::string> journal;
static std::atomic<bool> finalized{false};
static std::atomic<bool> usedAfterFinalize{false};
static int inits = 0, finalizes = 0;

static int fakeInit() { ++inits; journal.push_back("init"); finalized = false; return 0; }
static int fakeFinalize() { ++finalizes; journal.push_back("finalize"); finalized = true; return 0; }

// Stands for CoreController: its destructor joins a restore worker that is still inside an SSH call.
struct FakeApplication {
    std::thread worker;
    explicit FakeApplication(bool startWorker)
    {
        if (startWorker)
            worker = std::thread([] {
                std::this_thread::sleep_for(std::chrono::milliseconds(80)); // still preparing the uncached profile
                if (finalized)
                    usedAfterFinalize = true;
            });
    }
    ~FakeApplication()
    {
        if (worker.joinable())
            worker.join();
        journal.push_back("app destroyed");
    }
};

int main()
{
    { // normal exit: the scope is declared before the application, init after it, as in main.cpp
        SshLibraryScope ssh(&fakeInit, &fakeFinalize);
        FakeApplication app(true);
        ssh.init();
    }
    EXPECT(!usedAfterFinalize);
    EXPECT((journal == std::vector<std::string>{"init", "app destroyed", "finalize"}));
    EXPECT(inits == 1 && finalizes == 1);

    journal.clear();
    inits = finalizes = 0;
    { // the secondary-instance exit returns before any worker: init and finalize still pair up
        SshLibraryScope ssh(&fakeInit, &fakeFinalize);
        FakeApplication app(false);
        ssh.init();
        ssh.init();
    }
    EXPECT(inits == 1 && finalizes == 1);

    journal.clear();
    inits = finalizes = 0;
    { // an exit before init (no ssh_init yet) finalizes nothing
        SshLibraryScope ssh(&fakeInit, &fakeFinalize);
        FakeApplication app(false);
    }
    EXPECT(inits == 0 && finalizes == 0);

    if (failures_) {
        std::printf("ssh_shutdown_order_check: %d FAILED\n", failures_);
        return 1;
    }
    std::printf("ssh_shutdown_order_check: OK\n");
    return 0;
}


function appName()
{
    return installer.value("Name")
}

// AVPN: имена НЕ выводим из installer.value("Name") (=TribeVPN, cmake/CPack.cmake) — реальные
// бинари называются иначе: сервис = Tribe-service.exe (service/server/CMakeLists PROJECT,
// = SERVICE_NAME в version.h.in — клиент ищет сервис ИМЕННО с этим именем), GUI = AmneziaVPN.exe
// (upstream-имя цели клиента). Иначе sc create регистрирует несуществующий exe, а ярлыки бьют мимо.
function serviceName()
{
    return "Tribe-service"
}

function appExecutableFileName()
{
    if (runningOnWindows()) {
        return "AmneziaVPN.exe";
    } else {
        return appName();
    }
}

function runningOnWindows()
{
    return (systemInfo.kernelType === "winnt");
}

function runningOnMacOS()
{
    return (systemInfo.kernelType === "darwin");
}

function runningOnLinux()
{
    return (systemInfo.kernelType === "linux");
}

// AVPN (release 148): the Windows silent self-update runs this installer as LocalSystem from a
// one-shot scheduled task (deploy/tribe/tribe-update-runner.ps1 passes TribeSilentUpdate=1). Then
// there is no person in this session: the app is not started here (it would run as SYSTEM in
// session 0; the runner relaunches it in the person's session) and no desktop shortcut is written
// into the system profile (the app restores the person's own shortcut after the relaunch).
function silentSystemUpdate()
{
    return installer.value("TribeSilentUpdate") === "1";
}

function vcRuntimeIsInstalled()
{
    return (installer.findPath("msvcp140.dll", [installer.value("RootDir")+ "\\Windows\\System32\\"]).length !== 0)
}

function Component()
{
    component.loaded.connect(this, Component.prototype.componentLoaded);
    installer.installationFinished.connect(this, Component.prototype.installationFinishedPageIsShown);
    installer.finishButtonClicked.connect(this, Component.prototype.installationFinished);
}

Component.prototype.componentLoaded = function ()
{

}

Component.prototype.installationFinishedPageIsShown = function()
{
    if (installer.isInstaller() && installer.status === QInstaller.Success) {
        gui.clickButton(buttons.FinishButton);
    }
}

Component.prototype.createOperations = function()
{
    component.createOperations();

    if (runningOnWindows()) {

        if (!silentSystemUpdate()) {
            component.addOperation("CreateShortcut", "@TargetDir@/" + appExecutableFileName(),
                                   QDesktopServices.storageLocation(QDesktopServices.DesktopLocation) + "/" + appName() + ".lnk",
                                   "workingDirectory=@TargetDir@", "iconPath=@TargetDir@\\" + appExecutableFileName(), "iconId=0");
        }


        component.addElevatedOperation("CreateShortcut", "@TargetDir@/" + appExecutableFileName(),
                                       installer.value("AllUsersStartMenuProgramsPath") + "/" + appName() + ".lnk",
                                       "workingDirectory=@TargetDir@", "iconPath=@TargetDir@\\" + appExecutableFileName(), "iconId=0");

        if (!vcRuntimeIsInstalled()) {
            var vcRedistFileName = (systemInfo.currentCpuArchitecture.search("64") < 0) ? "vc_redist.x86.exe"
                                                                                       : "vc_redist.x64.exe";
            if (installer.findPath(vcRedistFileName, [installer.value("TargetDir").replace(/\//g, '\\')]).length !== 0) {
                component.addElevatedOperation("Execute", "@TargetDir@\\" + vcRedistFileName, "/install", "/quiet", "/norestart", "/log", "vc_redist.log");
            } else {
                console.log(vcRedistFileName + " is not bundled, relying on the application-local MSVC runtime");
            }
        } else {
            console.log("Microsoft Visual C++ Redistributable already installed");
        }

        let pu_path = installer.value("TargetDir").replace(/\//g, '\\') + "\\"
        component.addElevatedOperation("Execute",
                                       ["sc", "create", serviceName(), "binpath=", pu_path + serviceName() + ".exe",
                                        "start=", "auto", "depend=", "BFE/nsi"],
                                        "UNDOEXECUTE", "cmd", "/c", pu_path + "post_uninstall.cmd");
										
        component.addElevatedOperation("Execute", "cmd", "/c", pu_path + "post_install.cmd");
    } else if (runningOnMacOS()) {
        component.addElevatedOperation("Execute", "@TargetDir@/post_install.sh", "UNDOEXECUTE", "@TargetDir@/post_uninstall.sh");
    } else if (runningOnLinux()) {
        component.addElevatedOperation("Execute", "bash", "@TargetDir@/post_install.sh", "UNDOEXECUTE", "bash", "@TargetDir@/post_uninstall.sh");
    }
}

// AVPN: "Finish" is clicked more than once in an update over the running app: by installationFinishedPageIsShown above and
// by FinishedPageCallback of controlscript.js. The service and the app are started once.
var finishHandled = false;

Component.prototype.installationFinished = function()
{
    if (finishHandled) {
        return;
    }
    finishHandled = true;

    var command = "";
    var args = [];

    if ((installer.status === QInstaller.Success) && (installer.isInstaller() || installer.isUpdater())) {

        if (!installer.gainAdminRights()) {
            console.log("Fatal error! Cannot get admin rights!")
            finishHandled = false; // AVPN: the person may press "Finish" again
            return
        }

        if (runningOnWindows()) {
            command = "@TargetDir@/" + appExecutableFileName()

            var status1 = installer.execute("net", ["start", serviceName()])
            console.log(("%1 started with status: %2 ").arg(serviceName()).arg(status1))

            var status2 = installer.execute("sc", ["failure", serviceName(), "reset=", "100", "actions=", "restart/2000/restart/2000/restart/2000"])
            console.log(("Changed settings for %1 with status: %2 ").arg(serviceName()).arg(status2))

        } else if (runningOnMacOS()) {
            command = "/Applications/" + appName() + ".app/Contents/MacOS/" + appName();
        } else if (runningOnLinux()) {
	    command = "@TargetDir@/client/" + appName();
	}

        installer.dropAdminRights()

        if (silentSystemUpdate()) {
            console.log("Silent update: the app is relaunched by the update runner in the person's session");
            return;
        }
        processStatus = installer.executeDetached(command, args, installer.value("TargetDir"));
    }
}

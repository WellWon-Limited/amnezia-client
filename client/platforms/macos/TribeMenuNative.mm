// AVPN (macOS desktop only): the AppKit side of TribeMenuBar.h.
#import <AppKit/AppKit.h>

#include "TribeMenuBar.h"

#include <QJsonArray>

namespace avpn {

void macShowAboutPanel(const QString &version, const QString &build)
{
    [NSApp activateIgnoringOtherApps:YES];
    [NSApp orderFrontStandardAboutPanelWithOptions:@{
        NSAboutPanelOptionApplicationVersion : version.toNSString(),
        NSAboutPanelOptionVersion : build.toNSString(),
    }];
}

void macReleaseSettingsKey()
{
    for (NSMenuItem *item in NSApp.mainMenu.itemArray.firstObject.submenu.itemArray)
        if (item.hidden && [item.keyEquivalent isEqualToString:@","])
            item.keyEquivalent = @"";
}

void macRetitleStandardItems(const QString &services, const QString &hide, const QString &hideOthers, const QString &showAll)
{
    NSMenu *app = NSApp.mainMenu.itemArray.firstObject.submenu;
    for (NSMenuItem *item in app.itemArray) {
        if (item.submenu && item.submenu == NSApp.servicesMenu)
            item.title = services.toNSString();
        else if (item.action == @selector(hide:))
            item.title = hide.toNSString();
        else if (item.action == @selector(hideOtherApplications:))
            item.title = hideOthers.toNSString();
        else if (item.action == @selector(unhideAllApplications:))
            item.title = showAll.toNSString();
    }
}

#ifdef AVPN_DEV_TOOLS
static QString titleOf(NSMenuItem *top, NSUInteger index)
{
    // AppKit draws the application's own name for the first menu, whatever its title
    return index == 0 ? QStringLiteral("app") : QString::fromNSString(top.submenu.title);
}

QJsonObject macMenuDump()
{
    QJsonArray menus;
    NSUInteger index = 0;
    for (NSMenuItem *top in NSApp.mainMenu.itemArray) {
        const NSUInteger at = index++;
        if (top.hidden)
            continue;
        [top.submenu update]; // validation, as when the menu opens
        QJsonArray items;
        for (NSMenuItem *item in top.submenu.itemArray) {
            if (item.hidden)
                continue;
            if (item.separatorItem) {
                items << QStringLiteral("-");
                continue;
            }
            QJsonObject o{{QStringLiteral("title"), QString::fromNSString(item.title)},
                          {QStringLiteral("enabled"), bool(item.enabled)}};
            if (item.state == NSControlStateValueOn)
                o.insert(QStringLiteral("checked"), true);
            if (item.keyEquivalent.length > 0) {
                const NSEventModifierFlags m = item.keyEquivalentModifierMask;
                o.insert(QStringLiteral("key"), QStringLiteral("%1%2%3").arg(
                             m & NSEventModifierFlagOption ? QStringLiteral("Alt+") : QString(),
                             m & NSEventModifierFlagCommand ? QStringLiteral("Cmd+") : QString(),
                             QString::fromNSString(item.keyEquivalent)));
            }
            items << o;
        }
        menus << QJsonObject{{QStringLiteral("menu"), titleOf(top, at)}, {QStringLiteral("items"), items}};
    }
    return {{QStringLiteral("menus"), menus}};
}

bool macMenuPress(const QString &menu, const QString &item, QString *why)
{
    NSUInteger index = 0;
    for (NSMenuItem *top in NSApp.mainMenu.itemArray) {
        const NSUInteger at = index++;
        if (top.hidden || titleOf(top, at) != menu)
            continue;
        [top.submenu update];
        NSInteger i = 0;
        for (NSMenuItem *entry in top.submenu.itemArray) {
            if (!entry.hidden && QString::fromNSString(entry.title) == item) {
                if (!entry.enabled) {
                    *why = QStringLiteral("item_disabled");
                    return false;
                }
                [top.submenu performActionForItemAtIndex:i];
                return true;
            }
            ++i;
        }
        *why = QStringLiteral("no_such_item");
        return false;
    }
    *why = QStringLiteral("no_such_menu");
    return false;
}
#endif

} // namespace avpn

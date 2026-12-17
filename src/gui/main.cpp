// SPDX-License-Identifier: BSD-3-Clause
// Copyright 2026 Nitrux Latinoamericana S.C. <hello@nxos.org>

#include <QCoreApplication>
#include <QDate>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QSurfaceFormat>
#include <QUrl>

#include <KAboutData>
#include <KLocalizedQmlContext>
#include <KLocalizedString>
#include <KF6/KIO/kio_version.h>

#include <MauiKit4/Core/mauiapp.h>
#include <MauiKit4/FileBrowsing/moduleinfo.h>
#include <MauiKit4/TextEditor/moduleinfo.h>

#include "MachineManager.h"
#include "SpiceConsole.h"
#include <qqml.h>

int main(int argc, char *argv[])
{
    QSurfaceFormat format;
    format.setAlphaBufferSize(8);
    QSurfaceFormat::setDefaultFormat(format);

    QGuiApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("vxm-gui"));
    app.setDesktopFileName(QStringLiteral("org.nitrux.vxm-gui"));
    app.setApplicationVersion(QStringLiteral(VXM_VERSION));
    app.setOrganizationName(QStringLiteral("Nitrux"));
    app.setOrganizationDomain(QStringLiteral("nxos.org"));
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral("vxm-gui")));

    KLocalizedString::setApplicationDomain("vxm");
    KAboutData about(QStringLiteral("vxm-gui"),
                     i18n("VxM"),
                     QStringLiteral(VXM_VERSION),
                     i18n("Hypervisor orchestration utility for Nitrux."),
                     KAboutLicense::BSD_3_Clause,
                     i18n("© %1 Made by Nitrux | Built with MauiKit",
                          QString::number(QDate::currentDate().year())),
                     QStringLiteral(VXM_GIT_BRANCH) + QStringLiteral("/")
                         + QStringLiteral(VXM_GIT_COMMIT));
    about.addAuthor(QStringLiteral("Uri Herrera"), i18n("Developer"),
                    QStringLiteral("uri_herrera@nxos.org"));
    about.setHomepage(QStringLiteral("https://github.com/Nitrux/vxm"));
    about.setBugAddress(QByteArrayLiteral("https://github.com/Nitrux/vxm/issues"));
    about.setProgramLogo(app.windowIcon());
    about.setDesktopFileName(QStringLiteral("org.nitrux.vxm-gui"));
    const auto fileBrowsingData = MauiKitFileBrowsing::aboutData();
    about.addComponent(fileBrowsingData.name(), MauiKitFileBrowsing::buildVersion(),
                       fileBrowsingData.version(), fileBrowsingData.webAddress());
    const auto textEditorData = MauiKitTextEditor::aboutData();
    about.addComponent(textEditorData.name(), MauiKitTextEditor::buildVersion(),
                       textEditorData.version(), textEditorData.webAddress());
    about.addComponent(QStringLiteral("KIO"), QString(), QStringLiteral(KIO_VERSION_STRING));
    KAboutData::setApplicationData(about);
    MauiApp::instance()->setIconName(QStringLiteral("vxm-gui"));

    qmlRegisterType<SpiceConsole>("org.nitrux.vxm", 1, 0, "SpiceConsole");
    MachineManager machineManager;
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextObject(new KLocalizedQmlContext(&engine));

    engine.rootContext()->setContextProperty(QStringLiteral("machineManager"), &machineManager);

    const QUrl url(QStringLiteral("qrc:/org/nitrux/vxm/src/main.qml"));
    QObject::connect(&engine, &QQmlApplicationEngine::objectCreated, &app,
                     [url](QObject *object, const QUrl &objectUrl) {
        if (!object && objectUrl == url)
            QCoreApplication::exit(1);
    }, Qt::QueuedConnection);
    engine.load(url);

    return app.exec();
}

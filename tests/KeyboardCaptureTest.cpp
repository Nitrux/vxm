// SPDX-License-Identifier: BSD-3-Clause
#include "gui/KeyboardCapture.h"
#include <QQuickWindow>
#include <QElapsedTimer>
#include <QThread>
#include <iostream>
int main(int argc, char **argv) {
    QGuiApplication app(argc, argv);
    const auto platform = QGuiApplication::platformName();
    if (platform != "xcb" && !platform.startsWith("wayland")) return 77;
    QQuickWindow window;
    window.setColor(Qt::black);
    window.show(); window.requestActivate();
    QElapsedTimer deadline; deadline.start();
    while (!window.isActive() && deadline.elapsed() < 5000) {
        QCoreApplication::processEvents(); QThread::msleep(10);
    }
    if (!window.isActive()) { std::cerr << "Test window could not receive focus\n"; return 77; }
    {
        KeyboardCapture capture;
        if (!capture.acquire(&window)) { std::cerr << "Desktop keyboard capture is unsupported\n"; return 77; }
        if (!capture.acquire(&window)) return 1; // No duplicate Wayland inhibitor.
        capture.release(); capture.release();
        if (!capture.acquire(&window)) return 1;
    }
    KeyboardCapture replacement;
    if (!replacement.acquire(&window)) return 1; // Destructor released the previous grab.
    replacement.release();
    QCoreApplication::processEvents();
    std::cout << "Keyboard capture, release, reacquisition and destruction passed on " << platform.toStdString() << '\n';
}

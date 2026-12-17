// SPDX-License-Identifier: BSD-3-Clause
#include "gui/FramebufferTexture.h"
#include <rhi/qrhi_platform.h>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QOffscreenSurface>
#include <iostream>
#include <stdexcept>
static void require(bool condition, const char *message) { if (!condition) throw std::runtime_error(message); }
int main(int argc, char **argv) {
    // Opt in to real OpenGL uploads with VXM_TEST_RHI=opengl on a suitable display.
    const bool opengl = qEnvironmentVariable("VXM_TEST_RHI") == "opengl";
    std::unique_ptr<QCoreApplication> app;
    if (opengl) app = std::make_unique<QGuiApplication>(argc, argv);
    else app = std::make_unique<QCoreApplication>(argc, argv);
    std::unique_ptr<QOffscreenSurface> surface;
    QRhiNullInitParams parameters;
    QRhiGles2InitParams glParameters;
    if (opengl) { surface.reset(QRhiGles2InitParams::newFallbackSurface()); glParameters.fallbackSurface = surface.get(); }
    std::unique_ptr<QRhi> rhi(opengl ? QRhi::create(QRhi::OpenGLES2, &glParameters) : QRhi::create(QRhi::Null, &parameters));
    if (!rhi) return 77;
    try {
        auto counters = std::make_shared<PresentationCounters>();
        QImage image(QSize(128, 128), QImage::Format_RGB32); image.fill(Qt::black);
        FramebufferTexture texture(rhi.get(), image.size(), counters);
        require(texture.valid(), "Cannot allocate framebuffer texture");
        const auto *originalTexture = texture.rhiTexture();
        const auto submit = [&] {
            QRhiCommandBuffer *commands = nullptr;
            require(rhi->beginOffscreenFrame(&commands) == QRhi::FrameOpSuccess, "Cannot begin texture test frame");
            auto *batch = rhi->nextResourceUpdateBatch();
            texture.commitTextureOperations(rhi.get(), batch);
            commands->resourceUpdate(batch);
            rhi->endOffscreenFrame();
        };
        texture.updateImage(image, image.rect()); submit();
        require(counters->allocations == 1 && counters->uploads == 1, "Initial upload did not use one texture");
        const auto baseline = counters->uploadedPixels.load();
        const QRect first(0, 0, 2, 2), last(126, 126, 2, 2);
        image.setPixelColor(first.topLeft(), Qt::red);
        texture.updateImage(image, first);
        image.setPixelColor(first.topLeft(), Qt::green);
        image.setPixelColor(last.topLeft(), Qt::blue);
        texture.updateImage(image, QRegion(first) | last);
        submit();
        require(counters->allocations == 1 && texture.rhiTexture() == originalTexture, "Damage recreated the texture");
        require(counters->uploads == 2, "Unsubmitted updates were queued as stale uploads");
        require(counters->uploadedPixels - baseline == 8, "Disjoint uploads included unchanged pixels");
        QRhiReadbackResult pixels;
        QRhiCommandBuffer *commands = nullptr;
        require(rhi->beginOffscreenFrame(&commands) == QRhi::FrameOpSuccess, "Cannot read texture fixture");
        auto *readback = rhi->nextResourceUpdateBatch();
        readback->readBackTexture(QRhiReadbackDescription(texture.rhiTexture()), &pixels);
        commands->resourceUpdate(readback);
        rhi->endOffscreenFrame(); rhi->finish();
        // OpenGL readback returns GL_RGBA bytes even for a BGRA texture.
        const auto format = !opengl && pixels.format == QRhiTexture::BGRA8 ? QImage::Format_ARGB32 : QImage::Format_RGBA8888;
        const QImage rendered(reinterpret_cast<const uchar *>(pixels.data.constData()), pixels.pixelSize.width(), pixels.pixelSize.height(), format);
        require(!rendered.isNull() && rendered.pixelColor(first.topLeft()) == QColor(Qt::green)
            && rendered.pixelColor(last.topLeft()) == QColor(Qt::blue) && rendered.pixelColor(64, 64) == QColor(Qt::black),
            "Texture updates lost the latest pixels, opacity or unchanged content");
        submit();
        require(counters->uploads == 2, "An unchanged frame submitted a redundant upload");
        FramebufferTexture resized(rhi.get(), QSize(256, 128), counters);
        require(resized.valid() && counters->allocations == 2, "Resolution change did not allocate a replacement texture");
        std::cout << "Persistent texture, damage-region upload and coalescing tests passed.\n";
    } catch (const std::exception &error) { std::cerr << error.what() << '\n'; return 1; }
}

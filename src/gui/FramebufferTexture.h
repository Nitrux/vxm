// SPDX-License-Identifier: BSD-3-Clause
#pragma once
#include <QElapsedTimer>
#include <QImage>
#include <QRegion>
#include <QSGTexture>
#include <rhi/qrhi.h>
#include <atomic>
#include <memory>

struct PresentationCounters {
    std::atomic<quint64> copyNs{0}, uploadNs{0}, copies{0}, uploads{0}, copiedPixels{0}, uploadedPixels{0};
    std::atomic<quint64> allocations{0}, presented{0}, invalidations{0};
    std::atomic<bool> awaitingPresentation{false};
};

// Owned exclusively by the scene graph. Uploads hold small immutable damage snapshots,
// so the GUI can update the retained framebuffer without detaching a full shared image.
class FramebufferTexture final : public QSGTexture {
    QRhiTexture *texture_ = nullptr;
    QRhiTexture::Format format_;
    QRegion pendingDamage_;
    QList<QRhiTextureUploadEntry> pending_;
    std::shared_ptr<PresentationCounters> counters_;
public:
    FramebufferTexture(QRhi *rhi, const QSize &size, std::shared_ptr<PresentationCounters> counters)
        : format_(rhi->backend() != QRhi::Null && Q_BYTE_ORDER == Q_LITTLE_ENDIAN && rhi->isTextureFormatSupported(QRhiTexture::BGRA8)
              ? QRhiTexture::BGRA8 : QRhiTexture::RGBA8),
          counters_(std::move(counters)) {
        texture_ = rhi->newTexture(format_, size);
        if (!texture_->create()) { delete texture_; texture_ = nullptr; }
        else ++counters_->allocations;
    }
    ~FramebufferTexture() override { delete texture_; }
    bool valid() const { return texture_ != nullptr; }
    qint64 comparisonKey() const override { return reinterpret_cast<qint64>(texture_); }
    QRhiTexture *rhiTexture() const override { return texture_; }
    QSize textureSize() const override { return texture_ ? texture_->pixelSize() : QSize(); }
    bool hasAlphaChannel() const override { return false; }
    bool hasMipmaps() const override { return false; }
    void updateImage(const QImage &frame, const QRegion &damage) {
        QElapsedTimer timer; timer.start();
        pendingDamage_ |= damage.intersected(frame.rect());
        pending_.clear(); // Keep the newest pixels for all unsubmitted damage.
        for (const auto &rect : pendingDamage_) {
            auto image = frame.copy(rect);
            if (format_ == QRhiTexture::RGBA8) image = image.convertToFormat(QImage::Format_RGBA8888);
            QRhiTextureSubresourceUploadDescription patch(image);
            patch.setDestinationTopLeft(rect.topLeft());
            patch.setSourceSize(image.size());
            pending_.append(QRhiTextureUploadEntry(0, 0, patch));
        }
        counters_->copyNs += timer.nsecsElapsed();
    }
    void commitTextureOperations(QRhi *, QRhiResourceUpdateBatch *batch) override {
        if (pending_.isEmpty() || !texture_) return;
        QElapsedTimer timer; timer.start();
        QRhiTextureUploadDescription upload;
        upload.setEntries(pending_.cbegin(), pending_.cend());
        batch->uploadTexture(texture_, upload);
        for (const auto &rect : pendingDamage_) counters_->uploadedPixels += quint64(rect.width()) * rect.height();
        ++counters_->uploads;
        counters_->uploadNs += timer.nsecsElapsed(); // CPU submission time, not GPU execution time.
        pending_.clear(); pendingDamage_ = {};
    }
};

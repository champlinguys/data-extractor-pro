#include "gui/photo_collage.h"

#include <QApplication>
#include <QCheckBox>
#include <QCollator>
#include <QComboBox>
#include <QDate>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QDirIterator>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontMetricsF>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QImageReader>
#include <QLineEdit>
#include <QMessageBox>
#include <QPainter>
#include <QPainterPath>
#include <QPdfWriter>
#include <QProcess>
#include <QProgressDialog>
#include <QPushButton>
#include <QRegularExpression>
#include <QSettings>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <cmath>
#include <functional>
#include <thread>
#include <vector>

namespace de::gui {

namespace {

const QStringList kPhotoExts = {"jpg", "jpeg", "jpe", "png", "gif", "bmp", "tif",
                                "tiff", "webp", "heic", "heif"};

const QColor kAccent(0x2b, 0x7f, 0xd4);     // the logo's blue
const QColor kMuted(0xa0, 0xa8, 0xb2);
constexpr int kDpi = 200;                   // page and photo resolution

// ImageMagick, for what Qt has no plugin for here (HEIC, TIFF, WebP).
QString magickBinary() {
    QString p = QStandardPaths::findExecutable("magick");
    return p.isEmpty() ? QStandardPaths::findExecutable("convert") : p;
}

QImage onBlack(const QImage& img) {
    if (!img.hasAlphaChannel()) return img.convertToFormat(QImage::Format_RGB32);
    QImage out(img.size(), QImage::Format_RGB32);
    out.fill(Qt::black);
    QPainter p(&out);
    p.drawImage(0, 0, img);
    return out;
}

// Decode one photo, upright per its EXIF orientation, no longer than `maxEdge`
// on either side.
QImage decodePhoto(const QString& path, int maxEdge, const QString& magick) {
    QImage img;
    {
        QImageReader r(path);
        r.setAutoTransform(true);
        if (r.canRead()) {
            const QSize s = r.size();
            if (s.isValid() && std::max(s.width(), s.height()) > maxEdge)
                r.setScaledSize(s.scaled(maxEdge, maxEdge, Qt::KeepAspectRatio));
            img = r.read();
        }
    }
    if (img.isNull() && !magick.isEmpty()) {
        QProcess p;
        p.start(magick, {path + "[0]", "-auto-orient", "-thumbnail",
                         QString("%1x%1>").arg(maxEdge), "-background", "black",
                         "-flatten", "-quality", "92", "jpg:-"});
        if (p.waitForFinished(120000) && p.exitStatus() == QProcess::NormalExit &&
            p.exitCode() == 0)
            img.loadFromData(p.readAllStandardOutput(), "JPG");
        else {
            p.kill();
            p.waitForFinished(2000);
        }
    }
    if (img.isNull()) return img;
    if (std::max(img.width(), img.height()) > maxEdge)
        img = img.scaled(maxEdge, maxEdge, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    return onBlack(img);
}

// Trim a logo to its visible pixels: the shipped logos carry wide transparent
// or black borders that would otherwise eat the header.
QImage trimLogo(const QImage& src) {
    QImage img = src.convertToFormat(QImage::Format_ARGB32);
    int l = img.width(), t = img.height(), r = -1, b = -1;
    for (int y = 0; y < img.height(); ++y) {
        const QRgb* line = reinterpret_cast<const QRgb*>(img.constScanLine(y));
        for (int x = 0; x < img.width(); ++x) {
            const QRgb px = line[x];
            if (qAlpha(px) > 24 && std::max({qRed(px), qGreen(px), qBlue(px)}) > 40) {
                l = std::min(l, x); r = std::max(r, x);
                t = std::min(t, y); b = std::max(b, y);
            }
        }
    }
    if (r < 0) return img;
    return img.copy(QRect(QPoint(l, t), QPoint(r, b)).adjusted(-2, -2, 2, 2)
                        .intersected(img.rect()));
}

struct Grid {
    int cols = 1, rows = 1;
    double gap = 0, tileW = 0, tileH = 0;   // tiles all share the photos' typical shape
    double score = -1;                      // total photo area
};

// Columns x rows that make n tiles of the given aspect as big as they can be
// inside W x H.
Grid planGrid(int n, double W, double H, double aspect) {
    const double minWH = std::min(W, H);
    const double gap = minWH * (n <= 16 ? 0.010 : n <= 100 ? 0.006 : 0.003);
    Grid best;
    for (int c = 1; c <= n; ++c) {
        const int r = (n + c - 1) / c;
        const double cw = (W - (c - 1) * gap) / c, ch = (H - (r - 1) * gap) / r;
        if (cw <= 1 || ch <= 1) continue;
        const double tw = std::min(cw, ch * aspect), th = tw / aspect;
        const double score = n * tw * th;
        if (score > best.score * 1.0001) best = {c, r, gap, tw, th, score};
    }
    return best;
}

// Page layout, in device pixels at kDpi.
struct Page {
    bool landscape = false;
    double W = 0, H = 0, margin = 0, headerH = 0, footerH = 0;
    QRectF area;                            // where the photos go
    Grid grid;
};

Page planPage(bool landscape, int n, double aspect) {
    Page pg;
    pg.landscape = landscape;
    pg.W = (landscape ? 11.0 : 8.5) * kDpi;
    pg.H = (landscape ? 8.5 : 11.0) * kDpi;
    pg.margin = 0.35 * kDpi;
    pg.headerH = 0.95 * kDpi;
    pg.footerH = 0.32 * kDpi;
    pg.area = QRectF(pg.margin, pg.margin + pg.headerH, pg.W - 2 * pg.margin,
                     pg.H - 2 * pg.margin - pg.headerH - pg.footerH);
    pg.grid = planGrid(n, pg.area.width(), pg.area.height(), aspect);
    return pg;
}

// A diagonal watermark repeated across `rect`. The text shrinks with the
// tiles, so the rows stay close enough that every photo is crossed however
// many there are.
void drawWatermark(QPainter& p, const QRectF& rect, double tileMin, const QString& text) {
    if (text.trimmed().isEmpty() || rect.isEmpty()) return;
    QFont f("DejaVu Sans");
    f.setBold(true);
    const double byPage = std::min(rect.width(), rect.height()) / 8.0;
    f.setPixelSize(int(std::clamp(std::min(byPage, tileMin * 0.45), 22.0, 200.0)));
    f.setLetterSpacing(QFont::PercentageSpacing, 108);
    const QFontMetricsF fm(f, p.device());
    const QString unit = text.trimmed() + QString(6, QChar(' '));
    const double unitW = fm.horizontalAdvance(unit);
    const double diag = std::hypot(rect.width(), rect.height());
    const int reps = int(std::ceil(diag / unitW)) + 2;
    const QString row = unit.repeated(reps);
    const double step = fm.height() * 2.3;

    QPainterPath path;
    int i = 0;
    for (double y = -diag / 2; y <= diag / 2 + step; y += step, ++i)
        path.addText(-diag / 2 - unitW - (i % 2) * unitW / 2, y, f, row);

    p.save();
    p.setClipRect(rect);
    p.translate(rect.center());
    p.rotate(-30);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(QColor(0, 0, 0, 70), std::max(1.0, f.pixelSize() / 34.0)));
    p.setBrush(QColor(255, 255, 255, 80));
    p.drawPath(path);
    p.restore();
}

} // namespace

QStringList findCollageImages(const QString& dir, bool recursive) {
    QStringList out;
    QDirIterator it(dir, QDir::Files | QDir::Readable,
                    recursive ? QDirIterator::Subdirectories : QDirIterator::NoIteratorFlags);
    while (it.hasNext()) {
        const QString path = it.next();
        const QFileInfo fi = it.fileInfo();
        if (fi.fileName().startsWith("._")) continue;            // AppleDouble
        if (kPhotoExts.contains(fi.suffix().toLower())) out << path;
    }
    QCollator coll;
    coll.setNumericMode(true);
    coll.setCaseSensitivity(Qt::CaseInsensitive);
    std::sort(out.begin(), out.end(),
              [&](const QString& a, const QString& b) { return coll.compare(a, b) < 0; });
    return out;
}

QString defaultCollageLogo() {
    const QString home = QDir::homePath();
    for (const QString& rel : {"champlinguys/logos/champlin_nobackground.png",
                               "champlinguys/logos/champlin_blackbackground.png",
                               "champlinguys/logos/champlinguyslogo_bw.png",
                               "champlinguys/email-logo.png"}) {
        const QString p = QDir(home).filePath(rel);
        if (QFileInfo::exists(p)) return p;
    }
    return {};
}

CollageResult renderCollage(const CollageOptions& o, const QStringList& files,
                            std::atomic<int>& done, std::atomic<bool>& cancel) {
    CollageResult res;
    const int n = files.size();
    if (n == 0) { res.error = "No photos found in that folder."; return res; }

    // Decode in parallel. Even one photo gets at most a full page's worth of
    // pixels; past that, the more photos, the smaller each tile.
    const int maxEdge = int(std::clamp(4400.0 / std::sqrt(double(n)), 200.0, 2200.0));
    const QString magick = magickBinary();
    std::vector<QImage> imgs(n);
    std::atomic<int> next{0};
    const int nThreads = int(std::clamp(std::thread::hardware_concurrency(), 1u, 8u));
    std::vector<std::thread> pool;
    for (int t = 0; t < std::min(nThreads, n); ++t)
        pool.emplace_back([&] {
            for (int i; (i = next++) < n && !cancel;) {
                imgs[i] = decodePhoto(files[i], maxEdge, magick);
                ++done;
            }
        });
    for (auto& th : pool) th.join();
    if (cancel) { res.cancelled = true; return res; }

    std::vector<int> ok;
    std::vector<double> aspects;
    for (int i = 0; i < n; ++i) {
        if (imgs[i].isNull()) { res.unreadable << files[i]; continue; }
        ok.push_back(i);
        aspects.push_back(double(imgs[i].width()) / imgs[i].height());
    }
    if (ok.empty()) {
        res.error = "None of the photos in that folder could be read.";
        return res;
    }
    std::nth_element(aspects.begin(), aspects.begin() + aspects.size() / 2, aspects.end());
    const double aspect = std::clamp(aspects[aspects.size() / 2], 0.5, 2.0);
    const int m = int(ok.size());

    Page pg;
    if (o.orientation == 1) pg = planPage(false, m, aspect);
    else if (o.orientation == 2) pg = planPage(true, m, aspect);
    else {
        const Page port = planPage(false, m, aspect), land = planPage(true, m, aspect);
        pg = land.grid.score > port.grid.score ? land : port;
    }
    const Grid& g = pg.grid;

    const QString title = o.customer.trimmed().isEmpty()
                              ? QFileInfo(o.sourceDir).fileName()
                              : o.customer.trimmed();

    QPdfWriter pdf(o.outPath);
    pdf.setResolution(kDpi);
    pdf.setPageSize(QPageSize(QPageSize::Letter));
    pdf.setPageOrientation(pg.landscape ? QPageLayout::Landscape : QPageLayout::Portrait);
    pdf.setPageMargins(QMarginsF(0, 0, 0, 0));
    pdf.setTitle(title + " - Photo Collage");
    pdf.setCreator("Champlin Guys Data Recovery");

    QPainter p;
    if (!p.begin(&pdf)) {
        res.error = "Could not write " + o.outPath;
        return res;
    }
    p.setRenderHint(QPainter::SmoothPixmapTransform);
    p.fillRect(QRectF(0, 0, pg.W, pg.H), Qt::black);

    // ---- header: logo left, customer + summary right, blue rule under ----
    double logoW = 0;
    const double headTop = pg.margin, headH = pg.headerH - 0.18 * kDpi;
    if (!o.logoPath.isEmpty()) {
        QImage logo(o.logoPath);
        if (!logo.isNull()) {
            logo = trimLogo(logo);
            QSizeF s = QSizeF(logo.size()).scaled(pg.W * 0.42, headH, Qt::KeepAspectRatio);
            logo = logo.scaled(s.toSize(), Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
            p.drawImage(QPointF(pg.margin, headTop + (headH - s.height()) / 2), logo);
            logoW = s.width();
        }
    }
    const QRectF textBox(pg.margin + logoW + 0.25 * kDpi, headTop,
                         pg.W - 2 * pg.margin - logoW - 0.25 * kDpi, headH);
    QFont fTitle("DejaVu Sans");
    fTitle.setBold(true);
    fTitle.setPixelSize(int(0.22 * kDpi));
    QFont fSub("DejaVu Sans");
    fSub.setPixelSize(int(0.13 * kDpi));
    const QFontMetricsF fmT(fTitle, &pdf), fmS(fSub, &pdf);
    const double blockH = fmT.height() + 0.06 * kDpi + fmS.height();
    const double ty = textBox.top() + (textBox.height() - blockH) / 2;
    p.setFont(fTitle);
    p.setPen(Qt::white);
    p.drawText(QRectF(textBox.left(), ty, textBox.width(), fmT.height()),
               Qt::AlignRight | Qt::AlignVCenter,
               fmT.elidedText(title, Qt::ElideRight, textBox.width()));
    p.setFont(fSub);
    p.setPen(kMuted);
    const QString sub = QString("Recovered photos  \u00b7  %1 %2  \u00b7  %3")
                            .arg(m).arg(m == 1 ? "image" : "images")
                            .arg(QDate::currentDate().toString("MMMM d, yyyy"));
    p.drawText(QRectF(textBox.left(), ty + fmT.height() + 0.06 * kDpi, textBox.width(),
                      fmS.height()),
               Qt::AlignRight | Qt::AlignVCenter, sub);
    p.fillRect(QRectF(pg.margin, pg.margin + pg.headerH - 0.09 * kDpi,
                      pg.W - 2 * pg.margin, 0.015 * kDpi), kAccent);

    // ---- photos: a centered block of equal tiles, short last row centered ----
    const double blockW = g.cols * g.tileW + (g.cols - 1) * g.gap;
    const double blockHt = g.rows * g.tileH + (g.rows - 1) * g.gap;
    const QRectF block(pg.area.left() + (pg.area.width() - blockW) / 2,
                       pg.area.top() + (pg.area.height() - blockHt) / 2, blockW, blockHt);
    QRectF covered;
    for (int k = 0; k < m; ++k) {
        const int row = k / g.cols, col = k % g.cols;
        const int inRow = row == g.rows - 1 ? m - row * g.cols : g.cols;
        const double x0 = block.left() + (g.cols - inRow) * (g.tileW + g.gap) / 2;
        const QRectF tile(x0 + col * (g.tileW + g.gap), block.top() + row * (g.tileH + g.gap),
                          g.tileW, g.tileH);
        const QImage& img = imgs[ok[k]];
        QImage src = img;
        QRectF dst = tile;
        if (o.cropToFill) {
            const QSizeF c = QSizeF(tile.size()).scaled(img.size(), Qt::KeepAspectRatio);
            src = img.copy(QRectF((img.width() - c.width()) / 2, (img.height() - c.height()) / 2,
                                  c.width(), c.height()).toRect());
        } else {
            const QSizeF s = QSizeF(img.size()).scaled(tile.size(), Qt::KeepAspectRatio);
            dst = QRectF(tile.center().x() - s.width() / 2, tile.center().y() - s.height() / 2,
                         s.width(), s.height());
        }
        // Embed at the size it is drawn, not the decoded size: keeps the PDF small.
        const QSize px = dst.size().toSize().expandedTo(QSize(1, 1));
        if (src.width() > px.width() || src.height() > px.height())
            src = src.scaled(px, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
        p.drawImage(dst, src);
        p.setPen(QPen(QColor(255, 255, 255, 40), 1));
        p.setBrush(Qt::NoBrush);
        p.drawRect(dst);
        covered = covered.united(dst);
        imgs[ok[k]] = QImage();             // free as we go
    }

    drawWatermark(p, covered, std::min(g.tileW, g.tileH), o.watermark);

    // ---- footer ----
    QFont fFoot("DejaVu Sans");
    fFoot.setPixelSize(int(0.105 * kDpi));
    p.setFont(fFoot);
    const QRectF foot(pg.margin, pg.H - pg.margin - pg.footerH, pg.W - 2 * pg.margin, pg.footerH);
    p.setPen(kMuted);
    p.drawText(foot, Qt::AlignLeft | Qt::AlignBottom,
               "Watermarked preview \u00b7 originals are delivered without the watermark");
    p.setPen(kAccent);
    p.drawText(foot, Qt::AlignRight | Qt::AlignBottom, "Champlin Guys Data Recovery");

    if (!p.end()) {
        res.error = "Could not finish writing " + o.outPath;
        return res;
    }
    res.placed = m;
    return res;
}

// ---------------------------------------------------------------------------

PhotoCollageDialog::PhotoCollageDialog(QWidget* parent) : QDialog(parent) {
    setWindowTitle("Customer PDF Photo Collage");
    setMinimumWidth(620);
    QSettings s;
    auto* form = new QFormLayout(this);

    auto withBrowse = [&](QLineEdit* edit, std::function<void()> onBrowse) {
        auto* row = new QWidget(this);
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        h->addWidget(edit, 1);
        auto* b = new QPushButton("Browse...", row);
        connect(b, &QPushButton::clicked, this, onBrowse);
        h->addWidget(b);
        return row;
    };

    source_ = new QLineEdit(this);
    source_->setPlaceholderText("Folder of the customer's photos");
    form->addRow("Photos folder:", withBrowse(source_, [this] {
        QString start = source_->text().isEmpty()
                            ? QSettings().value("collage/lastSource").toString()
                            : source_->text();
        QString d = QFileDialog::getExistingDirectory(this, "Folder of photos", start);
        if (!d.isEmpty()) source_->setText(d);
    }));
    recursive_ = new QCheckBox("Include photos in subfolders", this);
    recursive_->setChecked(s.value("collage/recursive", true).toBool());
    form->addRow(QString(), recursive_);

    customer_ = new QLineEdit(this);
    customer_->setPlaceholderText("Shown in the heading (blank = the folder's name)");
    form->addRow("Customer name:", customer_);

    watermark_ = new QLineEdit(s.value("collage/watermark", "CHAMPLIN GUYS").toString(), this);
    form->addRow("Watermark:", watermark_);

    QString logo = s.value("collage/logo").toString();
    if (logo.isEmpty() || !QFileInfo::exists(logo)) logo = defaultCollageLogo();
    logo_ = new QLineEdit(logo, this);
    logo_->setPlaceholderText("No logo");
    form->addRow("Logo:", withBrowse(logo_, [this] {
        QString f = QFileDialog::getOpenFileName(this, "Logo", logo_->text(),
                                                 "Images (*.png *.jpg *.jpeg *.webp)");
        if (!f.isEmpty()) logo_->setText(f);
    }));

    orientation_ = new QComboBox(this);
    orientation_->addItems({"Auto (biggest photos)", "Portrait", "Landscape"});
    orientation_->setCurrentIndex(s.value("collage/orientation", 0).toInt());
    form->addRow("Page:", orientation_);
    crop_ = new QCheckBox("Crop photos into equal tiles (off: show each photo whole)",
                          this);
    crop_->setChecked(s.value("collage/crop", false).toBool());
    form->addRow(QString(), crop_);

    out_ = new QLineEdit(this);
    out_->setPlaceholderText("Where to save the PDF");
    form->addRow("Save PDF to:", withBrowse(out_, [this] {
        if (out_->text().isEmpty()) suggestOutput();
        QString f = QFileDialog::getSaveFileName(this, "Save collage PDF", out_->text(),
                                                 "PDF (*.pdf)");
        if (f.isEmpty()) return;
        if (!f.endsWith(".pdf", Qt::CaseInsensitive)) f += ".pdf";
        out_->setText(f);
        outEdited_ = true;
        confirmedOut_ = f;      // the save dialog already asked about replacing it
    }));
    connect(out_, &QLineEdit::textEdited, this, [this] { outEdited_ = true; });
    connect(source_, &QLineEdit::textChanged, this, [this] { suggestOutput(); });
    connect(customer_, &QLineEdit::textChanged, this, [this] { suggestOutput(); });

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    auto* go = buttons->addButton("Create PDF", QDialogButtonBox::AcceptRole);
    go->setDefault(true);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(go, &QPushButton::clicked, this, &PhotoCollageDialog::create);
    form->addRow(buttons);
}

// "<customer or folder> - Photo Collage.pdf" in the last folder a collage went to.
void PhotoCollageDialog::suggestOutput() {
    if (outEdited_) return;
    QString name = customer_->text().trimmed();
    if (name.isEmpty()) name = QFileInfo(source_->text().trimmed()).fileName();
    if (name.isEmpty()) return;
    name.replace(QRegularExpression(R"([/\\:*?"<>|])"), "_");
    QString dir = QSettings().value("collage/lastOutDir").toString();
    if (dir.isEmpty() || !QFileInfo(dir).isDir())
        dir = QStandardPaths::writableLocation(QStandardPaths::DesktopLocation);
    out_->setText(QDir(dir).filePath(name + " - Photo Collage.pdf"));
}

void PhotoCollageDialog::create() {
    CollageOptions o;
    o.sourceDir = QDir::cleanPath(source_->text().trimmed());
    o.recursive = recursive_->isChecked();
    o.customer = customer_->text();
    o.watermark = watermark_->text();
    o.logoPath = logo_->text().trimmed();
    o.orientation = orientation_->currentIndex();
    o.cropToFill = crop_->isChecked();
    o.outPath = out_->text().trimmed();

    if (o.sourceDir.isEmpty() || !QFileInfo(o.sourceDir).isDir()) {
        QMessageBox::warning(this, windowTitle(), "Choose the folder of photos.");
        return;
    }
    if (o.outPath.isEmpty()) {
        QMessageBox::warning(this, windowTitle(), "Choose where to save the PDF.");
        return;
    }
    if (!o.outPath.endsWith(".pdf", Qt::CaseInsensitive)) o.outPath += ".pdf";
    if (!QFileInfo(QFileInfo(o.outPath).absolutePath()).isDir()) {
        QMessageBox::warning(this, windowTitle(), "The folder to save the PDF in does not exist.");
        return;
    }
    if (!o.logoPath.isEmpty() && QImage(o.logoPath).isNull() &&
        QMessageBox::question(this, windowTitle(),
                              "The logo could not be read. Make the collage without it?") !=
            QMessageBox::Yes)
        return;
    if (o.outPath != confirmedOut_ && QFileInfo::exists(o.outPath) &&
        QMessageBox::question(this, windowTitle(),
                              QFileInfo(o.outPath).fileName() + " already exists. Replace it?") !=
            QMessageBox::Yes)
        return;

    QApplication::setOverrideCursor(Qt::WaitCursor);
    const QStringList files = findCollageImages(o.sourceDir, o.recursive);
    QApplication::restoreOverrideCursor();
    if (files.isEmpty()) {
        QMessageBox::warning(this, windowTitle(), "No photos found in " + o.sourceDir + ".");
        return;
    }

    QSettings s;
    s.setValue("collage/lastSource", o.sourceDir);
    s.setValue("collage/lastOutDir", QFileInfo(o.outPath).absolutePath());
    s.setValue("collage/recursive", o.recursive);
    s.setValue("collage/watermark", o.watermark);
    s.setValue("collage/logo", o.logoPath);
    s.setValue("collage/orientation", o.orientation);
    s.setValue("collage/crop", o.cropToFill);

    std::atomic<int> done{0};
    std::atomic<bool> cancel{false}, finished{false};
    CollageResult res;
    QProgressDialog progress("Reading photos...", "Cancel", 0, files.size() + 1, this);
    progress.setWindowTitle(windowTitle());
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setMinimumDuration(0);
    connect(&progress, &QProgressDialog::canceled, this, [&] { cancel = true; });

    std::thread worker([&] {
        res = renderCollage(o, files, done, cancel);
        finished = true;
    });
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        if (finished) { progress.accept(); return; }
        const int d = done;
        progress.setValue(d);
        progress.setLabelText(d < files.size()
                                  ? QString("Reading photos... %1 of %2").arg(d).arg(files.size())
                                  : QString("Writing the PDF..."));
    });
    timer.start(80);
    progress.exec();
    timer.stop();
    worker.join();

    if (res.cancelled) return;
    if (!res.error.isEmpty()) {
        QMessageBox::critical(this, windowTitle(), res.error);
        return;
    }

    QMessageBox box(this);
    box.setWindowTitle(windowTitle());
    box.setIcon(res.unreadable.isEmpty() ? QMessageBox::Information : QMessageBox::Warning);
    QString text = QString("Saved a one-page collage of %1 photo%2 to\n%3")
                       .arg(res.placed).arg(res.placed == 1 ? "" : "s").arg(o.outPath);
    if (!res.unreadable.isEmpty()) {
        text += QString("\n\n%1 file%2 could not be read and %3 left out.")
                    .arg(res.unreadable.size())
                    .arg(res.unreadable.size() == 1 ? "" : "s")
                    .arg(res.unreadable.size() == 1 ? "was" : "were");
        box.setDetailedText(res.unreadable.join('\n'));
    }
    box.setText(text);
    auto* openBtn = box.addButton("Open PDF", QMessageBox::AcceptRole);
    auto* folderBtn = box.addButton("Show Folder", QMessageBox::ActionRole);
    box.addButton(QMessageBox::Close);
    box.exec();
    if (box.clickedButton() == openBtn)
        QDesktopServices::openUrl(QUrl::fromLocalFile(o.outPath));
    else if (box.clickedButton() == folderBtn)
        QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(o.outPath).absolutePath()));
    accept();
}

} // namespace de::gui

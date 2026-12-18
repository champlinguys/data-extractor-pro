#include "gui/main_window.h"
#include "gui/hex_view.h"
#include "gui/settings.h"
#include "gui/preferences_dialog.h"
#include "gui/device_picker.h"
#include "gui/photo_collage.h"
#include "core/apple_double.h"
#include "core/file_times.h"
#include "core/file_owner.h"
#include "partition/partition.h"
#include "raid/raid.h"
#include "raid/raid_detect.h"
#include "optane/span_map.h"
#include "bitlocker/volume.h"
#include "bitlocker/fve.h"
#include "corestorage/cs.h"
#include "corestorage/source.h"
#include "corestorage/unlock.h"
#include <QBrush>
#include <QColor>

#include <QApplication>
#include <QFileDialog>
#include <QMessageBox>
#include <QMenuBar>
#include <QToolBar>
#include <QSplitter>
#include <QLabel>
#include <QStatusBar>
#include <QHeaderView>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QInputDialog>
#include <QPushButton>
#include <QDialogButtonBox>
#include <QProgressDialog>
#include <QMenu>
#include <QListWidget>
#include <QComboBox>
#include <QVBoxLayout>
#include <QTimer>
#include <QRegularExpression>
#include <functional>
#include <algorithm>
#include <vector>
#include <thread>
#include <fstream>
#include <filesystem>
#include <openssl/evp.h>

using namespace de;

namespace {
constexpr int RoleKind    = Qt::UserRole;       // ItemKind
constexpr int RolePart    = Qt::UserRole + 1;   // partition ordinal
constexpr int RoleNodeId  = Qt::UserRole + 2;   // FsNode.id
constexpr int RoleIsDir   = Qt::UserRole + 3;
constexpr int RoleSize    = Qt::UserRole + 4;
constexpr int RoleLoaded  = Qt::UserRole + 5;   // lazy-load guard
constexpr int RoleName    = Qt::UserRole + 6;
constexpr int RoleLocked  = Qt::UserRole + 7;   // partition is a locked encrypted volume
constexpr int RoleCrypto  = Qt::UserRole + 8;   // "bitlocker" or "corestorage"
constexpr int RoleDeleted = Qt::UserRole + 9;   // FsNode.isDeleted
// Set by "Uncheck Deleted" on a checked folder: its not-yet-loaded contents
// are selected *except* deleted entries. Cleared when the user ticks or unticks
// the folder (or one above it) again, which means "everything" once more.
constexpr int RoleSkipDeleted = Qt::UserRole + 10;

bool isCheckable(const QTreeWidgetItem* it) {
    return it->flags() & Qt::ItemIsUserCheckable;
}

QString humanSize(uint64_t n) {
    const char* u[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(n);
    int i = 0;
    while (v >= 1024.0 && i < 4) { v /= 1024.0; ++i; }
    return i == 0 ? QString("%1 B").arg(n) : QString::asprintf("%.1f %s", v, u[i]);
}
} // namespace

MainWindow::MainWindow() {
    setWindowTitle("Data Extractor Pro");
    resize(1100, 720);

    auto* openAct = new QAction("&Open Image...", this);
    openAct->setShortcut(QKeySequence::Open);
    connect(openAct, &QAction::triggered, this, &MainWindow::openImage);

    auto* openOptaneAct = new QAction("Open &Optane Set...", this);
    openOptaneAct->setShortcut(QKeySequence("Ctrl+Shift+O"));
    connect(openOptaneAct, &QAction::triggered, this, &MainWindow::openOptaneSet);

    auto* openRaidAct = new QAction("Open &RAID Set...", this);
    openRaidAct->setShortcut(QKeySequence("Ctrl+R"));
    connect(openRaidAct, &QAction::triggered, this, &MainWindow::openRaidSet);

    auto* uncheckDeletedAct = new QAction("Uncheck &Deleted", this);
    uncheckDeletedAct->setShortcut(QKeySequence("Ctrl+Shift+D"));
    uncheckDeletedAct->setToolTip("Untick every deleted file and folder, "
                                  "including inside checked folders not yet expanded");
    connect(uncheckDeletedAct, &QAction::triggered, this, &MainWindow::uncheckDeleted);

    auto* exportAct = new QAction("&Export Selected...", this);
    exportAct->setShortcut(QKeySequence("Ctrl+E"));
    connect(exportAct, &QAction::triggered, this, &MainWindow::exportSelected);

    auto* prefsAct = new QAction("&Preferences...", this);
    prefsAct->setShortcut(QKeySequence::Preferences);
    connect(prefsAct, &QAction::triggered, this, &MainWindow::openPreferences);

    auto* fileMenu = menuBar()->addMenu("&File");
    fileMenu->addAction(openAct);
    fileMenu->addAction(openOptaneAct);
    fileMenu->addAction(openRaidAct);
    fileMenu->addAction(exportAct);
    fileMenu->addSeparator();
    auto* quitAct = fileMenu->addAction("&Quit");
    connect(quitAct, &QAction::triggered, qApp, &QApplication::quit);

    auto* editMenu = menuBar()->addMenu("&Edit");
    editMenu->addAction(uncheckDeletedAct);
    editMenu->addSeparator();
    editMenu->addAction(prefsAct);

    auto* toolsMenu = menuBar()->addMenu("&Tools");
    auto* collageAct = toolsMenu->addAction("Customer PDF Photo &Collage...");
    connect(collageAct, &QAction::triggered, this, [this] {
        de::gui::PhotoCollageDialog dlg(this);
        dlg.exec();
    });

    auto* tb = addToolBar("Main");
    tb->addAction(openAct);
    tb->addAction(openOptaneAct);
    tb->addAction(uncheckDeletedAct);
    tb->addAction(exportAct);

    tree_ = new QTreeWidget;
    tree_->setColumnCount(3);
    tree_->setHeaderLabels({"Name", "Size", "Record"});
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    // Large directories can hold thousands of rows; uniform row heights let Qt
    // skip per-row height computation, a big scroll/populate speedup.
    tree_->setUniformRowHeights(true);
    connect(tree_, &QTreeWidget::itemExpanded, this, &MainWindow::onItemExpanded);
    connect(tree_, &QTreeWidget::itemSelectionChanged, this, &MainWindow::onItemSelected);
    connect(tree_, &QTreeWidget::itemChanged, this, &MainWindow::onItemChanged);
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(tree_, &QTreeWidget::customContextMenuRequested,
            this, &MainWindow::showTreeMenu);

    hex_ = new HexView;

    auto* split = new QSplitter(Qt::Horizontal);
    split->addWidget(tree_);
    split->addWidget(hex_);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 2);
    setCentralWidget(split);

    status_ = new QLabel("Open a disk image to begin (File -> Open Image)");
    statusBar()->addWidget(status_);

    applyPrefs(); // hex font size, etc. from persisted preferences
}

void MainWindow::openPreferences() {
    PreferencesDialog dlg(this);
    connect(&dlg, &PreferencesDialog::themeChanged, this, &MainWindow::applyPrefs);
    dlg.exec();
}

void MainWindow::applyPrefs() {
    // Apply the theme-driven bits the palette alone doesn't cover: the hex
    // view's monospace font size. Re-preview the current selection so the new
    // preview-size limit and font take effect immediately.
    QFont f = hex_->font();
    f.setPointSize(de::gui::prefs().hexFontPt);
    hex_->setFont(f);
    onItemSelected();
}

void MainWindow::openImage() {
    QString path = QFileDialog::getOpenFileName(
        this, "Open disk image", QString(),
        "Disk images (*.img *.dd *.raw *.bin *.dsk *.001);;All files (*)");
    if (!path.isEmpty()) loadImage(path);
}

void MainWindow::openOptaneSet() {
    QDialog dlg(this);
    dlg.setWindowTitle("Open Optane Set");
    dlg.setMinimumWidth(560);
    auto* form = new QFormLayout(&dlg);

    // A path field with a Browse button.
    auto pathRow = [&](const QString& title) -> QLineEdit* {
        auto* edit = new QLineEdit(&dlg);
        auto* browse = new QPushButton("Browse...", &dlg);
        auto* row = new QWidget(&dlg);
        auto* h = new QHBoxLayout(row);
        h->setContentsMargins(0, 0, 0, 0);
        h->addWidget(edit, 1);
        h->addWidget(browse);
        connect(browse, &QPushButton::clicked, this, [this, edit] {
            QString f = QFileDialog::getOpenFileName(
                this, "Select image", QString(),
                "Disk images (*.img *.dd *.raw *.bin *.001);;All files (*)");
            if (!f.isEmpty()) edit->setText(f);
        });
        form->addRow(title, row);
        return edit;
    };

    QLineEdit* qlcEdit = pathRow("QLC image:");
    QLineEdit* optEdit = pathRow("Optane image:");
    auto* hintEdit = new QLineEdit(&dlg);
    hintEdit->setPlaceholderText("Intel Cache start sector (blank = auto-scan, slow)");
    form->addRow("Cache sector:", hintEdit);

    // Pre-fill from the last session if the user enabled it (never the key).
    if (de::gui::prefs().rememberOptanePaths) {
        qlcEdit->setText(de::gui::prefs().lastQlcPath);
        optEdit->setText(de::gui::prefs().lastOptanePath);
        hintEdit->setText(de::gui::prefs().lastCacheSector);
    }
    auto* keyEdit = new QLineEdit(&dlg);
    keyEdit->setPlaceholderText("48-digit BitLocker recovery key (optional)");
    form->addRow("Recovery key:", keyEdit);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
                                         &dlg);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

    if (dlg.exec() != QDialog::Accepted) return;
    if (qlcEdit->text().isEmpty() || optEdit->text().isEmpty()) {
        QMessageBox::warning(this, "Open Optane Set", "Both images are required.");
        return;
    }
    uint64_t hint = UINT64_MAX;
    QString h = hintEdit->text().trimmed();
    if (!h.isEmpty()) hint = h.toULongLong() * 512ull;

    // Remember paths + cache sector for next time (deliberately NOT the key).
    if (de::gui::prefs().rememberOptanePaths) {
        de::gui::prefs().lastQlcPath = qlcEdit->text();
        de::gui::prefs().lastOptanePath = optEdit->text();
        de::gui::prefs().lastCacheSector = h;
        de::gui::savePrefs();
    }

    loadOptaneSet(qlcEdit->text(), optEdit->text(), hint, keyEdit->text().trimmed());
}

void MainWindow::loadOptaneSet(const QString& qlcPath, const QString& optanePath,
                               uint64_t cacheHintBytes, const QString& recoveryKey) {
    std::shared_ptr<ImageSource> qlc, opt;
    try {
        qlc = std::make_shared<RawImageSource>(qlcPath.toStdString());
        opt = std::make_shared<RawImageSource>(optanePath.toStdString());
    } catch (const std::exception& e) {
        QMessageBox::critical(this, "Open failed", e.what());
        return;
    }
    std::string key = recoveryKey.toStdString();
    // The merge + BitLocker key-stretch + reads over a slow image take several
    // seconds - do them on the worker so the UI never freezes.
    runOpen("Optane reconstruction", [this, qlc, opt, cacheHintBytes, key] {
        std::string why;
        auto merged = de::optane::makeSpanMerge(qlc, opt, cacheHintBytes, &why);
        if (!merged) {
            // Not every Optane module has a linear span we can decode. Rather
            // than refuse the case, open the QLC on its own and warn: it is
            // usually current except for blocks written shortly before failure.
            openWarning_ = "Couldn't reconstruct the Optane cache (" + why + ").\n\n"
                           "Opening the QLC image on its own. Data written shortly "
                           "before the failure may be stale or missing.";
            merged = qlc;
        }
        openedSource_ = merged;
        openedVols_ = prepareVolumes(merged, key);
    });
}

void MainWindow::openSourceSpec(const QString& spec) {
    if (!spec.startsWith("raid:")) { loadImage(spec); return; }

    // raid:auto:dev1,dev2  |  raid:stripe:128k:dev1,dev2  |  raid:concat:...
    QStringList parts = spec.mid(5).split(':');
    if (parts.size() < 2) {
        QMessageBox::critical(this, "Open failed",
                              "Expected raid:auto:<drive>,<drive> or "
                              "raid:stripe:<size>:<drive>,<drive>");
        return;
    }
    const QString mode = parts.takeFirst();
    uint64_t stripeBytes = 128 * 1024;
    if (mode == "stripe" && parts.size() >= 2) {
        QString s = parts.takeFirst().toLower();
        uint64_t mult = s.endsWith('k') ? 1024 : s.endsWith('m') ? 1024 * 1024 : 1;
        stripeBytes = s.remove(QRegularExpression("[km]$")).toULongLong() * mult;
    }

    std::vector<std::shared_ptr<ImageSource>> devs;
    for (const QString& path : parts.join(':').split(',', Qt::SkipEmptyParts)) {
        try {
            devs.push_back(std::make_shared<RawImageSource>(path.toStdString()));
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Open failed", e.what());
            return;
        }
    }
    if (devs.empty()) return;

    const int modeIndex = mode == "auto"     ? 0
                          : mode == "stripe" ? 1
                          : mode == "concat" ? 2
                                             : 3;
    openRaidDevices(devs, modeIndex, stripeBytes);
}

// Shared by the dialog and the command line: assemble the set (detecting the
// geometry if asked), check it, and populate the tree.
void MainWindow::openRaidDevices(std::vector<std::shared_ptr<ImageSource>> devs,
                                 int modeIndex, uint64_t stripeBytes) {
    runOpen("RAID set", [this, devs, modeIndex, stripeBytes] {
        std::shared_ptr<ImageSource> disk;
        if (modeIndex == 0) {
            auto r = de::raid::detect(devs);
            for (const auto& n : r.notes) openInfo_ += n + "\n";
            if (!r.assembled) {
                openError_ = "These drives could not be reassembled: " + r.summary +
                             "\n\nIf you know how the set was configured, choose "
                             "the geometry by hand instead.";
                return;
            }
            openInfo_ = "Reassembled as:\n  " + r.layout.describe() + "\n\n" +
                        "Confirmed by: " + r.summary + "\n" + openInfo_;
            disk = de::raid::assemble(r.layout);
        } else {
            de::raid::Layout layout;
            layout.level = modeIndex == 1   ? de::raid::Level::Stripe
                           : modeIndex == 2 ? de::raid::Level::Concat
                                            : de::raid::Level::Mirror;
            layout.stripeBytes = stripeBytes;
            layout.origin = "chosen by hand";
            for (const auto& d : devs) {
                de::raid::Member m;
                m.src = d;
                m.label = d->name();
                layout.members.push_back(std::move(m));
            }
            disk = de::raid::assemble(layout);
            if (!disk) {
                openError_ = "That geometry is not usable.";
                return;
            }
            // Check the chosen geometry rather than trusting it: a wrong stripe
            // size produces a browsable-looking volume full of shredded files.
            std::string ev;
            bool fsVerified = false;
            de::raid::scoreAssembled(disk, true, &ev, &fsVerified);
            if (fsVerified)
                openInfo_ = layout.describe() + "\n\nVerified: " + ev;
            else
                openWarning_ = "This geometry does not verify - the filesystems "
                               "on it do not read back correctly (" + ev +
                               ").\nAnything you export may be corrupt. Try "
                               "auto-detect, or a different stripe size.";
        }
        openedSource_ = disk;
        openedVols_ = prepareVolumes(disk, "");
    });
}

void MainWindow::openRaidSet() {
    QDialog dlg(this);
    dlg.setWindowTitle("Open RAID Set");
    dlg.setMinimumWidth(620);
    auto* layout = new QVBoxLayout(&dlg);

    layout->addWidget(new QLabel(
        "Add every drive in the set. Order only matters if you choose a "
        "geometry by hand -\nauto-detect works it out, then checks the result "
        "by reading the filesystem on it.", &dlg));

    auto* list = new QListWidget(&dlg);
    list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    layout->addWidget(list);

    auto* buttonRow = new QHBoxLayout();
    auto* addDevice = new QPushButton("Add Drive...", &dlg);
    auto* addImage = new QPushButton("Add Image File...", &dlg);
    auto* moveUp = new QPushButton("Move Up", &dlg);
    auto* moveDown = new QPushButton("Move Down", &dlg);
    auto* remove = new QPushButton("Remove", &dlg);
    for (auto* b : {addDevice, addImage, moveUp, moveDown, remove})
        buttonRow->addWidget(b);
    layout->addLayout(buttonRow);

    connect(addDevice, &QPushButton::clicked, [&] {
        // A file browser is no way to choose a physical disk: show the drives
        // themselves, with the model, serial, size and what is actually on
        // each one, so the right two can be told apart.
        for (const QString& p : de::gui::pickBlockDevices(
                 &dlg, "Select drives in the set", true)) {
            bool already = false;
            for (int i = 0; i < list->count(); ++i)
                if (list->item(i)->text() == p) already = true;
            if (!already) list->addItem(p);
        }
    });
    connect(addImage, &QPushButton::clicked, [&] {
        QStringList ps = QFileDialog::getOpenFileNames(
            &dlg, "Add image files", QString(),
            "Disk images (*.img *.dd *.raw *.bin *.001);;All files (*)");
        for (const auto& p : ps) list->addItem(p);
    });
    connect(remove, &QPushButton::clicked, [&] {
        qDeleteAll(list->selectedItems());
    });
    auto move = [list](int delta) {
        int row = list->currentRow();
        int to = row + delta;
        if (row < 0 || to < 0 || to >= list->count()) return;
        auto* item = list->takeItem(row);
        list->insertItem(to, item);
        list->setCurrentRow(to);
    };
    connect(moveUp, &QPushButton::clicked, [&] { move(-1); });
    connect(moveDown, &QPushButton::clicked, [&] { move(1); });

    auto* form = new QFormLayout();
    auto* mode = new QComboBox(&dlg);
    mode->addItem("Work it out automatically (recommended)");
    mode->addItem("RAID 0 - striped");
    mode->addItem("Concatenated - JBOD / spanned");
    mode->addItem("RAID 1 - mirrored");
    form->addRow("Geometry:", mode);

    auto* stripe = new QComboBox(&dlg);
    for (const char* s : {"4 KiB", "8 KiB", "16 KiB", "32 KiB", "64 KiB",
                          "128 KiB", "256 KiB", "512 KiB", "1 MiB", "2 MiB"})
        stripe->addItem(s);
    stripe->setCurrentIndex(5);
    stripe->setEnabled(false);
    form->addRow("Stripe size:", stripe);
    connect(mode, QOverload<int>::of(&QComboBox::currentIndexChanged),
            [stripe](int i) { stripe->setEnabled(i == 1); });
    layout->addLayout(form);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
                                         &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    layout->addWidget(buttons);

    if (dlg.exec() != QDialog::Accepted) return;

    std::vector<std::shared_ptr<ImageSource>> devs;
    QStringList labels;
    for (int i = 0; i < list->count(); ++i) {
        QString path = list->item(i)->text();
        try {
            devs.push_back(std::make_shared<RawImageSource>(path.toStdString()));
            labels << path;
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Open failed",
                                  QString("%1\n\nReading a drive directly usually "
                                          "needs root - try starting the program "
                                          "with sudo.").arg(e.what()));
            return;
        }
    }
    if (devs.size() < 2) {
        QMessageBox::warning(this, "Open RAID Set",
                             "Add at least two drives.");
        return;
    }

    const int modeIndex = mode->currentIndex();
    const uint64_t stripeBytes = 4096ull << stripe->currentIndex();
    openRaidDevices(std::move(devs), modeIndex, stripeBytes);
}

void MainWindow::loadImage(const QString& path) {
    std::shared_ptr<ImageSource> src;
    try {
        src = std::make_shared<RawImageSource>(path.toStdString());
    } catch (const std::exception& e) {
        QMessageBox::critical(this, "Open failed", e.what());
        return;
    }
    runOpen(QFileInfo(path).fileName(), [this, src] {
        openedSource_ = src;
        openedVols_ = prepareVolumes(src, "");
    });
}

std::vector<MainWindow::PreparedVol>
MainWindow::prepareVolumes(std::shared_ptr<ImageSource> source, const std::string& key) {
    std::vector<PreparedVol> out;
    for (auto& p : scanPartitions(source)) {
        std::shared_ptr<ImageSource> vol = p.asSource(source);
        // A BitLocker volume records its own size; prefer it over a partition
        // table that may be a generation behind (see reconcileVolumeSize).
        std::string note;
        vol = de::bitlocker::reconcileVolumeSize(source, p.firstByte, vol, &note);
        if (!note.empty())
            openWarning_ += "Partition " + std::to_string(p.index) + ": " + note + "\n";
        QString fsName = QString::fromStdString(detectFilesystemName(*vol));
        if (!key.empty() && fsName.startsWith("BitLocker")) {
            // A cipher we can't decrypt would only yield garbage, so check the
            // method before trying the key (see methodSupported).
            auto md = de::bitlocker::parseFve(*vol);
            if (md && !de::bitlocker::methodSupported(md->method)) {
                fsName = QString("BitLocker %1 (cipher not supported yet)")
                             .arg(de::bitlocker::methodName(md->method));
            } else if (auto dec = de::bitlocker::unlockVolume(vol, key)) {
                vol = dec;
                fsName = QString::fromStdString(detectFilesystemName(*vol))
                             + "  (BitLocker unlocked)";
            } else {
                fsName = "BitLocker (unlock failed - wrong key?)";
            }
        }
        out.push_back({p.index, p.typeName, fsName.toStdString(), p.lengthBytes, vol});
    }
    return out;
}

void MainWindow::runOpen(const QString& label, std::function<void()> producer) {
    openDone_ = false;
    openError_.clear();
    openWarning_.clear();
    openInfo_.clear();
    openedSource_.reset();
    openedVols_.clear();

    // Not cancelable: the engine calls (merge/unlock) aren't interruptible.
    // The busy dialog exists so the event loop keeps running (no "not
    // responding") while the worker does the heavy lifting.
    QProgressDialog progress("Reconstructing and reading the volume...\nThis can take "
                             "a moment over a slow drive.", QString(), 0, 0, this);
    progress.setWindowTitle("Opening");
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setCancelButton(nullptr);
    progress.setMinimumDuration(0);

    std::thread worker([this, producer] { producer(); openDone_ = true; });

    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [this, &progress] {
        if (openDone_.load()) progress.accept();
    });
    timer.start(80);
    progress.exec();
    timer.stop();
    worker.join();

    if (!openError_.empty()) {
        QMessageBox::critical(this, "Open", QString::fromStdString(openError_));
        return;
    }
    if (!openWarning_.empty())
        QMessageBox::warning(this, "Open", QString::fromStdString(openWarning_));
    if (!openInfo_.empty())
        QMessageBox::information(this, "Open", QString::fromStdString(openInfo_));
    buildTree(openedVols_, label, openedSource_ ? openedSource_->size() : 0);
}

void MainWindow::buildTree(const std::vector<PreparedVol>& vols, const QString& label,
                           unsigned long long totalSize) {
    image_ = openedSource_;
    tree_->clear();
    mounts_.clear();
    volumes_.clear();
    hex_->clearData();

    for (const auto& v : vols) {
        volumes_[v.index] = v.source;
        QString fsName = QString::fromStdString(v.fsName);
        auto* item = new QTreeWidgetItem(tree_);
        item->setText(0, QString("[%1] %2  (%3)")
                             .arg(v.index)
                             .arg(QString::fromStdString(v.typeName))
                             .arg(fsName));
        item->setText(1, humanSize(v.lengthBytes));
        item->setData(0, RoleKind, static_cast<int>(ItemKind::Partition));
        item->setData(0, RolePart, v.index);
        item->setData(0, RoleLoaded, false);
        // Offer the right-click unlock only where a key can actually help: a
        // locked volume or a wrong-key attempt. A "cipher not supported yet"
        // row is a correct-key dead end, so it gets no unlock action.
        bool bdeLocked = fsName.startsWith("BitLocker (encrypted)") ||
                         fsName.startsWith("BitLocker (unlock failed");
        bool csLocked  = fsName.startsWith("CoreStorage / FileVault 2") ||
                         fsName.startsWith("FileVault 2 (unlock failed");
        bool unlockable = bdeLocked || csLocked;
        item->setData(0, RoleLocked, unlockable);
        item->setData(0, RoleCrypto,
                      csLocked ? QString("corestorage") : QString("bitlocker"));
        if (bdeLocked)
            item->setToolTip(0, "Locked BitLocker volume - right-click to enter "
                                "the recovery key");
        else if (csLocked)
            item->setToolTip(0, "Locked FileVault 2 volume - right-click to enter "
                                "the password");
        // Add the lazy-load placeholder (what gives the row its expand arrow)
        // only for a filesystem detectFilesystem() can mount: not a stub label
        // ("... not yet implemented"), not an unrecognised volume, and not any
        // BitLocker row that isn't actually unlocked (locked, wrong key, or a
        // cipher we can't decrypt).
        bool bitlockerNotBrowsable =
            fsName.startsWith("BitLocker") && !fsName.contains("unlocked");
        bool corestorageNotBrowsable =
            (fsName.startsWith("CoreStorage") || fsName.startsWith("FileVault 2")) &&
            !fsName.contains("unlocked");
        bool browsable = !fsName.contains("not yet implemented") &&
                          fsName != "Unknown" &&
                          !bitlockerNotBrowsable && !corestorageNotBrowsable;
        if (browsable)
            item->addChild(new QTreeWidgetItem({QString("...")}));
    }
    status_->setText(QString("%1 - %2, %3 partition(s)")
                         .arg(label).arg(humanSize(totalSize)).arg(vols.size()));
}

void MainWindow::showTreeMenu(const QPoint& pos) {
    QTreeWidgetItem* item = tree_->itemAt(pos);
    if (!item) return;
    // Only partition rows carry an unlock action, and only while still locked.
    auto kind = static_cast<ItemKind>(item->data(0, RoleKind).toInt());
    if (kind != ItemKind::Partition) return;

    QMenu menu(this);
    if (item->data(0, RoleLocked).toBool()) {
        bool cs = item->data(0, RoleCrypto).toString() == "corestorage";
        QAction* unlock = menu.addAction(cs ? "Unlock FileVault 2..."
                                            : "Unlock BitLocker...");
        if (cs)
            connect(unlock, &QAction::triggered, this,
                    [this, item] { unlockCoreStorageItem(item); });
        else
            connect(unlock, &QAction::triggered, this,
                    [this, item] { unlockBitLockerItem(item); });
    }
    if (!menu.isEmpty())
        menu.exec(tree_->viewport()->mapToGlobal(pos));
}

void MainWindow::unlockBitLockerItem(QTreeWidgetItem* partitionItem) {
    int part = partitionItem->data(0, RolePart).toInt();
    auto vit = volumes_.find(part);
    if (vit == volumes_.end() || !vit->second) return;

    bool ok = false;
    QString key = QInputDialog::getText(
        this, "Unlock BitLocker",
        "Enter the 48-digit BitLocker recovery key for this volume:",
        QLineEdit::Normal, QString(), &ok);
    key = key.trimmed();
    if (!ok || key.isEmpty()) return;

    // Key stretching (~1M SHA-256 rounds) plus reads over a slow (possibly
    // reconstructed Optane) image can take several seconds, so run the unlock on
    // a worker thread behind a modal busy dialog - same pattern as runOpen - to
    // keep the event loop responsive instead of freezing the window.
    std::shared_ptr<ImageSource> enc = vit->second;
    std::string keyStd = key.toStdString();
    std::shared_ptr<ImageSource> dec;
    bool cipherSupported = true;   // set from the volume's declared method
    std::string cipherName;
    std::atomic<bool> done{false};

    QProgressDialog progress("Deriving the key and unlocking the volume...\n"
                             "This can take a moment.", QString(), 0, 0, this);
    progress.setWindowTitle("Unlocking");
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setCancelButton(nullptr);   // the unlock isn't interruptible
    progress.setMinimumDuration(0);

    std::thread worker([&] {
        // The cipher is a property of the volume, independent of the key: even a
        // correct key can't yield readable data for a method we can't decrypt
        // (e.g. the Elephant-diffuser CBC variants), so note it up front.
        if (auto md = de::bitlocker::parseFve(*enc)) {
            cipherName = de::bitlocker::methodName(md->method);
            cipherSupported = de::bitlocker::methodSupported(md->method);
        }
        dec = de::bitlocker::unlockVolume(enc, keyStd);
        done = true;
    });
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        if (done.load()) progress.accept();
    });
    timer.start(80);
    progress.exec();
    timer.stop();
    worker.join();

    if (!dec) {
        QMessageBox::warning(this, "Unlock BitLocker",
            "Could not unlock this volume. Check the recovery key and try again.\n\n"
            "(The key must be the 48-digit recovery key, in eight groups of six "
            "digits.)");
        return;
    }

    if (!cipherSupported) {
        // Key was right (dec is non-null), but this build can't decrypt the
        // volume's cipher, so its plaintext would be garbage. Say so plainly and
        // mark the row rather than presenting an empty/unreadable filesystem.
        QString cn = QString::fromStdString(cipherName);
        QMessageBox::warning(this, "Unlock BitLocker",
            QString("The recovery key is correct, but this volume uses %1, which "
                    "this build cannot decrypt yet.\n\nSupport for that cipher is "
                    "still pending.").arg(cn));
        partitionItem->setData(0, RoleLocked, false);   // retrying won't help
        partitionItem->setToolTip(0, QString());
        QString typeName = QString(partitionItem->text(0)).section('(', 0, 0).trimmed();
        partitionItem->setText(0, QString("%1  (BitLocker %2 - cipher not supported yet)")
                                      .arg(typeName).arg(cn));
        return;
    }

    // Swap the decrypted view in, drop any stale mount, and turn the row into a
    // browsable one with a fresh lazy placeholder.
    volumes_[part] = dec;
    mounts_.erase(part);
    partitionItem->setData(0, RoleLocked, false);
    partitionItem->setData(0, RoleLoaded, false);
    partitionItem->setToolTip(0, QString());

    QString fsName = QString::fromStdString(detectFilesystemName(*dec))
                         + "  (BitLocker unlocked)";
    QString typeName = QString(partitionItem->text(0)).section('(', 0, 0).trimmed();
    partitionItem->setText(0, QString("%1  (%2)").arg(typeName).arg(fsName));

    while (partitionItem->childCount() > 0)
        delete partitionItem->takeChild(0);
    partitionItem->addChild(new QTreeWidgetItem({QString("...")}));
    partitionItem->setExpanded(true);
    status_->setText("BitLocker volume unlocked.");
}

void MainWindow::unlockCoreStorageItem(QTreeWidgetItem* partitionItem) {
    int part = partitionItem->data(0, RolePart).toInt();
    auto vit = volumes_.find(part);
    if (vit == volumes_.end() || !vit->second) return;

    bool ok = false;
    QString secretText = QInputDialog::getText(
        this, "Unlock FileVault 2",
        "Enter the FileVault 2 password for this volume - a login password of\n"
        "any account allowed to unlock the disk, or the personal recovery key.\n"
        "\n"
        "A CoreStorage volume key in hex (64 characters for AES-XTS-128) works\n"
        "here too, if you already have one.",
        QLineEdit::Normal, QString(), &ok);
    secretText = secretText.trimmed();
    if (!ok || secretText.isEmpty()) return;

    // Hex of the right length can only be a volume key; anything else is a
    // password, which the key store has to be walked for.
    auto key = de::corestorage::parseVolumeKey(secretText.toStdString());
    std::string password = key ? std::string() : secretText.toStdString();

    // Finding the logical volume means trial-decrypting a sector per candidate
    // offset over what may be a slow image, so run it on a worker thread behind
    // a modal busy dialog - the same pattern as the BitLocker unlock above.
    std::shared_ptr<ImageSource> enc = vit->second;
    std::shared_ptr<ImageSource> dec;
    std::string note;
    std::atomic<bool> done{false};

    QProgressDialog progress("Deriving the volume key and looking for the logical\n"
                             "volume. This can take a moment.", QString(), 0, 0, this);
    progress.setWindowTitle("Unlocking");
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setCancelButton(nullptr);   // the unlock isn't interruptible
    progress.setMinimumDuration(0);

    std::thread worker([&] {
        if (!key) {
            // Stretching the password is deliberately slow, and the metadata it
            // is checked against has to be read off the disk first, so this
            // belongs on the worker thread with the search that follows it.
            auto header = de::corestorage::parseHeader(*enc);
            if (header)
                key = de::corestorage::volumeKeyFromPassword(*enc, *header,
                                                             password, &note);
            else
                note = "not a CoreStorage volume";
        }
        if (key) dec = de::corestorage::unlockVolume(enc, *key, &note);
        done = true;
    });
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [&] {
        if (done.load()) progress.accept();
    });
    timer.start(80);
    progress.exec();
    timer.stop();
    worker.join();

    if (!dec) {
        QMessageBox::warning(this, "Unlock FileVault 2",
            QString("Could not unlock this volume.\n\n%1")
                .arg(QString::fromStdString(note)));
        QString typeName = QString(partitionItem->text(0)).section('(', 0, 0).trimmed();
        partitionItem->setText(0, QString("%1  (FileVault 2 (unlock failed - wrong "
                                          "password or key?))").arg(typeName));
        return;
    }

    // Swap the decrypted view in, drop any stale mount, and turn the row into a
    // browsable one with a fresh lazy placeholder.
    volumes_[part] = dec;
    mounts_.erase(part);
    partitionItem->setData(0, RoleLocked, false);
    partitionItem->setData(0, RoleLoaded, false);
    partitionItem->setToolTip(0, QString());

    QString fsName = QString::fromStdString(detectFilesystemName(*dec))
                         + "  (FileVault 2 unlocked)";
    QString typeName = QString(partitionItem->text(0)).section('(', 0, 0).trimmed();
    partitionItem->setText(0, QString("%1  (%2)").arg(typeName).arg(fsName));

    while (partitionItem->childCount() > 0)
        delete partitionItem->takeChild(0);
    partitionItem->addChild(new QTreeWidgetItem({QString("...")}));
    partitionItem->setExpanded(true);
    status_->setText(QString::fromStdString("FileVault 2 volume unlocked - " + note));
}

Filesystem* MainWindow::mountFor(QTreeWidgetItem* partitionItem) {
    int part = partitionItem->data(0, RolePart).toInt();
    auto it = mounts_.find(part);
    if (it != mounts_.end()) return it->second.get();
    auto vit = volumes_.find(part);
    if (vit == volumes_.end()) return nullptr;
    auto fs = detectFilesystem(vit->second);
    Filesystem* raw = fs.get();
    mounts_[part] = std::move(fs);
    return raw;
}

QTreeWidgetItem* MainWindow::makeNode(const FsNode& node, int partIndex, ItemKind kind) {
    auto* item = new QTreeWidgetItem;
    item->setText(0, QString::fromStdString(node.name));
    // A recovered-but-deleted object is still exportable, but the user has to
    // be able to tell it apart at a glance: its contents may since have been
    // partly overwritten, and its name can collide with a live file's.
    if (node.isDeleted) {
        QString tip = QString::fromStdString(node.name) +
                      "\n\nDeleted - recovered from a directory entry whose "
                      "in-use flag was cleared.";
        QColor color(0xB0, 0x60, 0x00);
        const int pm = node.reallocatedPermille;
        if (pm < 0) {
            tip += " The data may have been partly or wholly overwritten since; "
                   "check it after exporting.";
        } else if (pm == 0) {
            tip += "\n\nNone of its clusters have been reused by another file, "
                   "so its data is most likely intact.";
        } else if (pm < 1000) {
            // Red rather than amber: a partial overwrite exports cleanly and
            // only fails when opened, so it is the case most worth flagging.
            color = QColor(0xC0, 0x30, 0x20);
            tip += QString("\n\n%1% of its clusters now belong to other files: "
                           "that part of an export will be their data, not this "
                           "file's. Video and archives usually need repair.")
                       .arg(pm / 10.0, 0, 'f', 1);
        } else {
            // Wholly reused: whatever exports is another file's content under
            // this name. Greyed and struck through so it is not mistaken for a
            // recovery.
            color = QColor(0x80, 0x80, 0x80);
            QFont f = item->font(0);
            f.setStrikeOut(true);
            item->setFont(0, f);
            tip += "\n\nOverwritten: every cluster it occupied now belongs to "
                   "another file. An export would contain that file's data, not "
                   "this one's.";
        }
        item->setForeground(0, QBrush(color));
        item->setToolTip(0, tip);
    }
    item->setText(1, node.isDir ? QString() : humanSize(node.size));
    item->setText(2, QString::number(node.id));
    item->setData(0, RoleKind, static_cast<int>(kind));
    item->setData(0, RolePart, partIndex);
    item->setData(0, RoleNodeId, static_cast<qulonglong>(node.id));
    item->setData(0, RoleIsDir, node.isDir);
    item->setData(0, RoleSize, static_cast<qulonglong>(node.size));
    item->setData(0, RoleLoaded, false);
    item->setData(0, RoleName, QString::fromStdString(node.name));
    item->setData(0, RoleDeleted, node.isDeleted);
    // Checkbox for export selection (folders included). Checking a folder
    // exports its whole subtree (walked from the filesystem, so lazy-unloaded
    // children are included). We manage tri-state manually rather than with
    // Qt::ItemIsAutoTristate, because that flag suppresses the folder's own
    // checkbox while its only child is the lazy "..." placeholder.
    item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
    item->setCheckState(0, Qt::Unchecked);
    if (node.isDir)
        item->addChild(new QTreeWidgetItem({QString("...")})); // lazy placeholder
    return item;
}

void MainWindow::populateChildren(QTreeWidgetItem* item) {
    if (item->data(0, RoleLoaded).toBool()) return;
    {
        // Silently: any setData fires itemChanged, which onItemChanged would
        // take for the user re-ticking this folder - and a re-tick wipes its
        // "Uncheck Deleted" exclusion.
        QSignalBlocker quiet(tree_);
        item->setData(0, RoleLoaded, true);
    }

    Filesystem* fs = mountFor(item);
    // Remove the placeholder child.
    while (item->childCount() > 0) delete item->takeChild(0);
    if (!fs) {
        item->addChild(new QTreeWidgetItem({QString("(no readable filesystem)")}));
        return;
    }

    int part = item->data(0, RolePart).toInt();
    auto kind = static_cast<ItemKind>(item->data(0, RoleKind).toInt());
    FsNode dir;
    if (kind == ItemKind::Partition) {
        dir = fs->root();
    } else {
        dir.id = item->data(0, RoleNodeId).toULongLong();
        dir.isDir = true;
    }

    auto children = fs->listDir(dir);
    // Directories first, then alphabetical - the usual browse ordering.
    std::sort(children.begin(), children.end(), [](const FsNode& a, const FsNode& b) {
        if (a.isDir != b.isDir) return a.isDir > b.isDir;
        return a.name < b.name;
    });

    // Bulk-insert: building the items then adding them in one addChildren()
    // call avoids a per-item layout/repaint (the cause of the hang on large
    // folders). Disabling updates and blocking the itemChanged signal during
    // the insert keeps it from doing thousands of redundant passes.
    tree_->setUpdatesEnabled(false);
    QSignalBlocker blocker(tree_);

    bool parentChecked = isCheckable(item) && item->checkState(0) == Qt::Checked;
    bool skipDeleted = parentChecked && item->data(0, RoleSkipDeleted).toBool();
    bool leftOut = false;
    QList<QTreeWidgetItem*> kids;
    kids.reserve(static_cast<int>(children.size()));
    for (const auto& c : children) {
        auto* child = makeNode(c, part, c.isDir ? ItemKind::Directory : ItemKind::File);
        // Newly-revealed children inherit a checked parent's export selection,
        // minus deleted entries if "Uncheck Deleted" was applied to it.
        if (parentChecked) {
            if (skipDeleted && c.isDeleted) {
                leftOut = true;
            } else {
                child->setCheckState(0, Qt::Checked);
                if (skipDeleted) child->setData(0, RoleSkipDeleted, true);
            }
        }
        kids.push_back(child);
    }
    if (kids.isEmpty())
        kids.push_back(new QTreeWidgetItem({QString("(empty)")}));
    item->addChildren(kids);
    // The folder now shows what it always meant: partly selected.
    if (leftOut) refreshCheckStates(item);

    tree_->setUpdatesEnabled(true);
}

void MainWindow::onItemExpanded(QTreeWidgetItem* item) {
    auto kind = static_cast<ItemKind>(item->data(0, RoleKind).toInt());
    if (kind == ItemKind::Partition || kind == ItemKind::Directory)
        populateChildren(item);
}

void MainWindow::onItemSelected() {
    auto items = tree_->selectedItems();
    if (items.size() != 1) return;
    auto* item = items.first();
    auto kind = static_cast<ItemKind>(item->data(0, RoleKind).toInt());
    if (kind != ItemKind::File) { hex_->clearData(); return; }

    Filesystem* fs = mountFor(item);
    if (!fs) return;
    FsNode f;
    f.id = item->data(0, RoleNodeId).toULongLong();
    f.size = item->data(0, RoleSize).toULongLong();
    // Preview only the head of the file, per the configured preview size, so
    // selecting a multi-GB file doesn't read it all into memory.
    const size_t kPreview = static_cast<size_t>(de::gui::prefs().previewKiB) * 1024;
    std::vector<uint8_t> head;
    fs->readFileStream(f, [&](const uint8_t* d, size_t n) -> bool {
        size_t take = std::min(n, kPreview - head.size());
        head.insert(head.end(), d, d + take);
        return head.size() < kPreview; // stop once we have enough
    });
    hex_->setData(head);
    status_->setText(QString("%1 - %2")
                         .arg(item->data(0, RoleName).toString())
                         .arg(humanSize(f.size)));
}

void MainWindow::onItemChanged(QTreeWidgetItem* item, int column) {
    if (column != 0 || updatingChecks_) return;
    if (!(item->flags() & Qt::ItemIsUserCheckable)) return;
    Qt::CheckState st = item->checkState(0);
    if (st == Qt::PartiallyChecked) return; // set by us, not a user toggle

    updatingChecks_ = true;
    // Down: apply the (un)check to all loaded descendants. A deliberate toggle
    // means the whole folder, deleted entries included, so it also drops any
    // "Uncheck Deleted" exclusion on the way.
    item->setData(0, RoleSkipDeleted, false);
    std::function<void(QTreeWidgetItem*)> applyDown = [&](QTreeWidgetItem* it) {
        for (int i = 0; i < it->childCount(); ++i) {
            auto* c = it->child(i);
            if (isCheckable(c)) {
                c->setCheckState(0, st);
                c->setData(0, RoleSkipDeleted, false);
                applyDown(c);
            }
        }
    };
    applyDown(item);

    // Up: recompute each ancestor's state from its (loaded) children.
    refreshCheckStates(item->parent());
    updatingChecks_ = false;
}

void MainWindow::refreshCheckStates(QTreeWidgetItem* p) {
    const bool wasUpdating = updatingChecks_;
    updatingChecks_ = true;
    for (; p && isCheckable(p); p = p->parent()) {
        int checked = 0, unchecked = 0, total = 0;
        for (int i = 0; i < p->childCount(); ++i) {
            auto* c = p->child(i);
            if (!isCheckable(c)) continue;
            ++total;
            if (c->checkState(0) == Qt::Checked) ++checked;
            else if (c->checkState(0) == Qt::Unchecked) ++unchecked;
        }
        if (total == 0) continue;
        p->setCheckState(0, checked == total ? Qt::Checked
                            : unchecked == total ? Qt::Unchecked
                            : Qt::PartiallyChecked);
    }
    updatingChecks_ = wasUpdating;
}

void MainWindow::uncheckDeleted() {
    int unticked = 0;
    updatingChecks_ = true;
    tree_->setUpdatesEnabled(false);

    std::function<void(QTreeWidgetItem*)> untickAll = [&](QTreeWidgetItem* it) {
        it->setCheckState(0, Qt::Unchecked);
        it->setData(0, RoleSkipDeleted, false);
        for (int i = 0; i < it->childCount(); ++i)
            if (isCheckable(it->child(i))) untickAll(it->child(i));
    };
    // Post-order, so each folder's tri-state is re-derived from children that
    // have already been settled.
    std::function<void(QTreeWidgetItem*)> walk = [&](QTreeWidgetItem* it) {
        for (int i = 0; i < it->childCount(); ++i) {
            auto* c = it->child(i);
            if (!isCheckable(c) || c->checkState(0) == Qt::Unchecked) continue;
            if (c->data(0, RoleDeleted).toBool()) {
                untickAll(c);
                ++unticked;
                continue;
            }
            // Selected live entry: whatever of it isn't loaded yet must leave
            // deleted entries out too, both on export and when expanded later.
            c->setData(0, RoleSkipDeleted, true);
            walk(c);
            int checked = 0, unchecked = 0, total = 0;
            for (int k = 0; k < c->childCount(); ++k) {
                auto* g = c->child(k);
                if (!isCheckable(g)) continue;
                ++total;
                if (g->checkState(0) == Qt::Checked) ++checked;
                else if (g->checkState(0) == Qt::Unchecked) ++unchecked;
            }
            if (total > 0)
                c->setCheckState(0, checked == total ? Qt::Checked
                                    : unchecked == total ? Qt::Unchecked
                                    : Qt::PartiallyChecked);
        }
    };
    for (int i = 0; i < tree_->topLevelItemCount(); ++i)
        walk(tree_->topLevelItem(i));

    tree_->setUpdatesEnabled(true);
    updatingChecks_ = false;
    status_->setText(QString("Unchecked %1 deleted item(s) in the expanded folders; "
                             "deleted entries in checked folders not yet expanded "
                             "will be left out of the export too.")
                         .arg(unticked));
}

namespace {
// What a checked row selects, for deciding how to export it.
//   all:        everything beneath it, deleted entries included.
//   allButDel:  every live entry beneath it and no deleted one - what
//               "Uncheck Deleted" leaves behind.
// A row that is neither is a hand-picked mix and is exported piece by piece.
struct Selection { bool all = false; bool allButDel = false; };

Selection selectionOf(const QTreeWidgetItem* it) {
    Selection s;
    const Qt::CheckState st = it->checkState(0);
    if (st == Qt::Unchecked) return s;
    const bool skip = it->data(0, RoleSkipDeleted).toBool();
    const bool loaded = it->data(0, RoleLoaded).toBool();
    const bool isDir = it->data(0, RoleIsDir).toBool();
    int checkableKids = 0;
    if (isDir && loaded)
        for (int i = 0; i < it->childCount(); ++i)
            if (isCheckable(it->child(i))) ++checkableKids;
    if (checkableKids == 0) {
        // A file, a folder never expanded, or an empty one: its own tick and
        // flag are the whole story.
        if (st != Qt::Checked) return s;
        s.all = !skip || !isDir;   // the flag only matters below a folder
        s.allButDel = skip || !isDir;
        return s;
    }
    s.all = s.allButDel = true;
    for (int i = 0; i < it->childCount(); ++i) {
        const auto* c = it->child(i);
        if (!isCheckable(c)) continue;
        const Selection cs = selectionOf(c);
        if (c->data(0, RoleDeleted).toBool()) {
            // A deleted child is fine for allButDel only when it is left out.
            s.all = s.all && cs.all;
            s.allButDel = s.allButDel && c->checkState(0) == Qt::Unchecked;
        } else {
            s.all = s.all && cs.all;
            s.allButDel = s.allButDel && cs.allButDel;
        }
        if (!s.all && !s.allButDel) break;
    }
    return s;
}
} // namespace

void MainWindow::collectExportRoots(QTreeWidgetItem* item,
                                    QList<QTreeWidgetItem*>& out,
                                    QList<bool>& skipDeleted) {
    for (int i = 0; i < item->childCount(); ++i) {
        auto* c = item->child(i);
        if (!isCheckable(c) || c->checkState(0) == Qt::Unchecked) continue;
        const Selection s = selectionOf(c);
        if (s.all) {                       // whole subtree
            out.push_back(c); skipDeleted.push_back(false);
        } else if (s.allButDel) {          // whole subtree, deleted entries left out
            out.push_back(c); skipDeleted.push_back(true);
        } else {
            collectExportRoots(c, out, skipDeleted); // hand-picked: dig in
        }
    }
}

namespace {
// ext4/most Linux filesystems cap a path component at 255 *bytes*, not
// characters - a name that looks short can still blow the limit once
// multi-byte UTF-8 (CJK, emoji, ...) is counted. Leave headroom below that
// for what the caller tacks on afterward: a " (N)" collision suffix and a
// hash sidecar extension (".sha256" is the longest, 7 bytes).
constexpr int kMaxNameBytes = 200;

// Drop trailing Unicode code points (not UTF-16 code units, which would risk
// slicing a surrogate pair in half) until the UTF-8 encoding fits maxBytes.
QString truncateUtf8(const QString& s, int maxBytes) {
    if (s.toUtf8().size() <= maxBytes) return s;
    QVector<uint> cps = s.toUcs4();
    while (!cps.isEmpty()) {
        cps.removeLast();
        QString candidate = QString::fromUcs4(cps.constData(), cps.size());
        if (candidate.toUtf8().size() <= maxBytes) return candidate;
    }
    return QString();
}

QString sanitizeName(const QString& name) {
    QString s = name;
    s.replace('/', '_').replace('\\', '_');
    s.remove(QChar(0));
    if (s.isEmpty() || s == "." || s == "..") s = "_";
    if (s.toUtf8().size() <= kMaxNameBytes) return s;

    // Keep the extension intact when there plainly is one, so a truncated
    // file still opens in whatever app expects that suffix.
    int dot = s.lastIndexOf('.');
    QString stem = s, ext;
    if (dot > 0 && s.size() - dot <= 16) {
        stem = s.left(dot);
        ext = s.mid(dot);
    }
    stem = truncateUtf8(stem, kMaxNameBytes - ext.toUtf8().size());
    if (stem.isEmpty()) stem = "_";
    return stem + ext;
}
} // namespace

// Worker-thread recursion: mirror a node to disk. Touches no Qt widgets; talks
// to the UI only through the atomic counters and the mutex-guarded name.
void MainWindow::exportWalk(Filesystem* fs, const FsNode& node, const QString& destDir,
                            std::vector<uint64_t>& ancestors, int depth,
                            bool skipDeleted) {
    if (exportCancel_.load()) return;
    QString safe = sanitizeName(QString::fromStdString(node.name));
    QString outPath = QDir(destDir).filePath(safe);
    if (node.isDir) {
        // A damaged volume can hold a directory entry whose cluster points back
        // at one of its own ancestors. Following it mirrors the same subtree
        // over and over, one level deeper each lap, until the destination is
        // full - so refuse to descend into a directory already open above us.
        //
        // The check is against the *current path*, not every directory visited:
        // the same directory legitimately appearing under two different parents
        // is not a loop, and must still be exported both times.
        const uint64_t ident = fs->dirIdentity(node);
        if (ident != 0 &&
            std::find(ancestors.begin(), ancestors.end(), ident) != ancestors.end()) {
            ++exportCycles_;
            return;
        }
        // Backstop for what dirIdentity() cannot see: a cycle whose directories
        // differ each lap, and filesystems that return 0 for "unknown".
        if (depth >= de::kMaxWalkDepth) {
            ++exportCycles_;
            return;
        }

        QDir().mkpath(outPath);
        de::applyInvokingOwner(outPath.toStdString());
        if (ident != 0) ancestors.push_back(ident);
        for (const auto& c : fs->listDir(node)) {
            if (skipDeleted && c.isDeleted) continue;
            exportWalk(fs, c, outPath, ancestors, depth + 1, skipDeleted);
            if (exportCancel_.load()) {
                if (ident != 0) ancestors.pop_back();
                return;
            }
        }
        if (ident != 0) ancestors.pop_back();
        // After the children, not before: writing them bumps the directory's
        // own mtime, so stamping it first would be undone.
        if (exportKeepTimes_)
            de::applyFileTimes(outPath.toStdString(), fs->fileTimes(node));
    } else {
        {
            std::lock_guard<std::mutex> lk(exportNameMutex_);
            exportName_ = safe.toStdString();
        }
        // Name-collision policy. The error_code overloads matter here: a
        // stat() failure that isn't ENOENT (e.g. ENAMETOOLONG on a name that
        // dodged the truncation budget) must read as "doesn't exist yet",
        // not throw filesystem_error and kill the whole export thread.
        std::error_code existsEc;
        if (std::filesystem::exists(outPath.toStdString(), existsEc)) {
            if (exportCollision_ == 2) return;                 // skip
            if (exportCollision_ == 0) {                       // rename: file (1), (2)...
                QFileInfo fi(outPath);
                for (int n = 1; ; ++n) {
                    QString cand = QDir(fi.path()).filePath(
                        fi.completeBaseName() + QString(" (%1)").arg(n) +
                        (fi.suffix().isEmpty() ? "" : "." + fi.suffix()));
                    std::error_code ec;
                    if (!std::filesystem::exists(cand.toStdString(), ec)) { outPath = cand; break; }
                }
            }
            // exportCollision_ == 1 (overwrite): fall through, truncating open.
        }

        // Optional hash-on-export.
        EVP_MD_CTX* md = nullptr;
        const char* sidecarExt = nullptr;
        if (exportHashKind_ == 1) { md = EVP_MD_CTX_new(); EVP_DigestInit_ex(md, EVP_md5(), nullptr); sidecarExt = ".md5"; }
        else if (exportHashKind_ == 2) { md = EVP_MD_CTX_new(); EVP_DigestInit_ex(md, EVP_sha256(), nullptr); sidecarExt = ".sha256"; }

        std::ofstream os(outPath.toStdString(), std::ios::binary | std::ios::trunc);
        if (!os) { ++exportFails_; if (md) EVP_MD_CTX_free(md); return; }
        bool ok = fs->readFileStream(node, [&](const uint8_t* d, size_t n) -> bool {
            os.write(reinterpret_cast<const char*>(d), static_cast<std::streamsize>(n));
            if (md) EVP_DigestUpdate(md, d, n);
            exportBytes_ += n;
            return static_cast<bool>(os) && !exportCancel_.load();
        });
        os.close();
        if (ok && !exportCancel_.load()) {
            ++exportFiles_;
            // Resource fork (classic HFS): write an AppleDouble "._name"
            // sidecar if present. macOS reassembles that back into a real
            // resource fork when the folder is copied onto an HFS+/APFS volume,
            // so the customer gets a working file rather than a live-looking
            // file plus an inert blob of bytes beside it.
            std::string rsrcPath;
            if (auto rsrc = fs->readResourceFork(node); !rsrc.empty()) {
                std::string dataPath = outPath.toStdString();
                if (de::writeAppleDouble(dataPath, rsrc))
                    rsrcPath = de::appleDoublePath(dataPath);
            }
            // Restore the source dates once the data is on disk. The resource
            // fork is part of the same original file, so it gets them too; the
            // hash sidecar keeps the real time we computed it.
            if (exportKeepTimes_) {
                FsTimes t = fs->fileTimes(node);
                de::applyFileTimes(outPath.toStdString(), t);
                if (!rsrcPath.empty()) de::applyFileTimes(rsrcPath, t);
            }
            // Unconditional, unlike the dates: the customer needs to be able to
            // read the file whether or not they asked to keep the timeline.
            de::applyInvokingOwner(outPath.toStdString());
            if (!rsrcPath.empty()) de::applyInvokingOwner(rsrcPath);
            if (md) {  // write "<hex>  <filename>" sidecar next to the file
                unsigned char dig[EVP_MAX_MD_SIZE]; unsigned int dl = 0;
                EVP_DigestFinal_ex(md, dig, &dl);
                std::string hex; hex.reserve(dl * 2);
                static const char* h = "0123456789abcdef";
                for (unsigned i = 0; i < dl; ++i) { hex += h[dig[i] >> 4]; hex += h[dig[i] & 0xF]; }
                std::ofstream sc((outPath + sidecarExt).toStdString());
                sc << hex << "  " << QFileInfo(outPath).fileName().toStdString() << "\n";
                sc.close();
                de::applyInvokingOwner((outPath + sidecarExt).toStdString());
            }
        } else {
            ++exportFails_;
            std::error_code ec;
            std::filesystem::remove(outPath.toStdString(), ec); // drop partial
        }
        if (md) EVP_MD_CTX_free(md);
    }
}

void MainWindow::exportSelected() {
    // Gather the roots of every checked subtree.
    QList<QTreeWidgetItem*> roots;
    QList<bool> rootSkipDeleted;
    for (int i = 0; i < tree_->topLevelItemCount(); ++i)
        collectExportRoots(tree_->topLevelItem(i), roots, rootSkipDeleted);
    if (roots.isEmpty()) {
        QMessageBox::information(this, "Export",
            "Tick the checkbox next to the files or folders you want to export.\n"
            "Checking a folder exports its entire contents, preserving structure.");
        return;
    }

    // Start the folder picker at the configured default, if any.
    QString destDir = QFileDialog::getExistingDirectory(
        this, "Export to folder", de::gui::prefs().defaultExportDir);
    if (destDir.isEmpty()) return;

    // Snapshot export options from preferences (worker won't touch prefs).
    switch (de::gui::prefs().hashOnExport) {
        case de::gui::HashKind::Md5:    exportHashKind_ = 1; break;
        case de::gui::HashKind::Sha256: exportHashKind_ = 2; break;
        default:                        exportHashKind_ = 0; break;
    }
    switch (de::gui::prefs().collision) {
        case de::gui::Collision::Overwrite: exportCollision_ = 1; break;
        case de::gui::Collision::Skip:      exportCollision_ = 2; break;
        default:                            exportCollision_ = 0; break;
    }
    exportKeepTimes_ = de::gui::prefs().preserveTimestamps;

    // Resolve the filesystem + node for each root on the UI thread (mounting
    // reads the image); the worker then owns all image access exclusively.
    struct Job { Filesystem* fs; FsNode node; bool skipDeleted; };
    std::vector<Job> jobs;
    for (int r = 0; r < roots.size(); ++r) {
        auto* root = roots[r];
        Filesystem* fs = mountFor(root);
        if (!fs) continue;
        FsNode node;
        node.id = root->data(0, RoleNodeId).toULongLong();
        node.name = root->data(0, RoleName).toString().toStdString();
        node.isDir =
            static_cast<ItemKind>(root->data(0, RoleKind).toInt()) == ItemKind::Directory;
        jobs.push_back({fs, node, rootSkipDeleted[r]});
    }

    exportCancel_ = false; exportDone_ = false; exportUserCancelled_ = false;
    exportBytes_ = 0; exportFiles_ = 0; exportFails_ = 0; exportCycles_ = 0;
    { std::lock_guard<std::mutex> lk(exportNameMutex_); exportName_.clear(); }

    QProgressDialog progress("Starting export...", "Cancel", 0, 0, this);
    progress.setWindowTitle("Exporting");
    progress.setWindowModality(Qt::ApplicationModal);
    progress.setMinimumDuration(0);
    // Only a real Cancel click / Esc / close sets the flag - no processEvents
    // polling that could trip it spuriously.
    connect(&progress, &QProgressDialog::canceled, this, [this] {
        exportCancel_ = true;
        exportUserCancelled_ = true;
    });

    // Background worker: does all image I/O; never touches widgets. An
    // exception escaping a std::thread's function is std::terminate() - the
    // whole app dies mid-export instead of just failing the one file - so
    // this is the last line of defense behind exportWalk's own error_code
    // use: any filesystem_error we didn't anticipate still gets counted as a
    // failure instead of taking down a recovery job that may not be
    // repeatable (source media on its way out, one-shot export window, ...).
    std::thread worker([this, jobs, destDir] {
        try {
            for (const auto& j : jobs) {
                // Fresh chain per root: two checked roots are independent walks.
                std::vector<uint64_t> ancestors;
                exportWalk(j.fs, j.node, destDir, ancestors, 0, j.skipDeleted);
                if (exportCancel_.load()) break;
            }
        } catch (const std::exception&) {
            ++exportFails_;
            exportCancel_ = true;
        }
        exportDone_ = true;
    });

    // UI-thread timer drives the progress label and closes the dialog when done.
    QTimer timer;
    connect(&timer, &QTimer::timeout, this, [this, &progress] {
        std::string nm;
        { std::lock_guard<std::mutex> lk(exportNameMutex_); nm = exportName_; }
        progress.setLabelText(QString("Exporting: %1\n%2 in %3 files")
                                  .arg(QString::fromStdString(nm))
                                  .arg(humanSize(exportBytes_.load()))
                                  .arg(exportFiles_.load()));
        if (exportDone_.load()) progress.accept(); // ends exec() without cancel
    });
    timer.start(150);

    progress.exec();       // normal event loop runs here - UI stays responsive
    timer.stop();
    exportCancel_ = true;  // ensure the worker unwinds if the dialog closed early
    worker.join();

    bool cancelled = exportUserCancelled_.load();
    QMessageBox::information(this, "Export complete",
        QString("Exported %1 file(s), %2%3%4.")
            .arg(exportFiles_.load())
            .arg(humanSize(exportBytes_.load()))
            .arg(exportFails_.load() ? QString(", %1 failed").arg(exportFails_.load()) : QString())
            .arg(cancelled ? " (cancelled)" : ""));

    // Worth saying out loud rather than burying: a loop means the source
    // directory tree is damaged, and the export is correspondingly incomplete.
    if (exportCycles_.load())
        QMessageBox::warning(this, "Directory loop in the source",
            QString("Stopped descending %1 time(s) because a folder pointed back "
                    "into a folder that already contained it.\n\n"
                    "That is damage in the source volume's directory tree, not a "
                    "problem with the export. Everything reachable without going "
                    "around the loop was exported; anything reachable *only* "
                    "through it was not.")
                .arg(exportCycles_.load()));
}

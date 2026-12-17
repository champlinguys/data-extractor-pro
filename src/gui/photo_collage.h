#pragma once
#include <QDialog>
#include <QString>
#include <QStringList>
#include <atomic>

class QLineEdit;
class QCheckBox;
class QComboBox;

// Customer PDF photo collage: every photo in a folder on ONE page, on a black
// background, under the Champlin Guys logo, with a diagonal watermark tiled
// across all of them. Meant as a proof-of-recovery handout, not a copy.
namespace de::gui {

struct CollageOptions {
    QString sourceDir;
    bool recursive = true;
    QString customer;                 // heading; empty -> the folder's name
    QString watermark = "CHAMPLIN GUYS";
    QString logoPath;                 // empty or unreadable -> no logo
    int orientation = 0;              // 0 auto, 1 portrait, 2 landscape
    bool cropToFill = false;          // crop photos to fill their tiles
    QString outPath;
};

struct CollageResult {
    int placed = 0;
    QStringList unreadable;           // paths that could not be decoded
    QString error;                    // non-empty -> nothing usable was written
    bool cancelled = false;
};

// Photo files under `dir`, in natural path order. Skips hidden files and
// AppleDouble "._" companions.
QStringList findCollageImages(const QString& dir, bool recursive);

// The logo we ship with by default, if it is on this machine.
QString defaultCollageLogo();

// Build the PDF. Touches no widgets, so it runs on a worker thread; `done`
// counts decoded photos, `cancel` is polled between them.
CollageResult renderCollage(const CollageOptions& o, const QStringList& files,
                            std::atomic<int>& done, std::atomic<bool>& cancel);

class PhotoCollageDialog : public QDialog {
    Q_OBJECT
public:
    explicit PhotoCollageDialog(QWidget* parent = nullptr);

private:
    void suggestOutput();
    void create();

    QLineEdit* source_ = nullptr;
    QCheckBox* recursive_ = nullptr;
    QLineEdit* customer_ = nullptr;
    QLineEdit* watermark_ = nullptr;
    QLineEdit* logo_ = nullptr;
    QComboBox* orientation_ = nullptr;
    QCheckBox* crop_ = nullptr;
    QLineEdit* out_ = nullptr;
    bool outEdited_ = false;          // stop auto-naming once the user picks a path
    QString confirmedOut_;            // path the save dialog already OK'd replacing
};

} // namespace de::gui

#pragma once

#include <QDialog>
#include <QMap>
#include "include/engine/services/Po0Service.h"

class QCheckBox;
class QComboBox;
class QDialogButtonBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

class DialogPo0Whitelist final : public QDialog {
    Q_OBJECT
public:
    explicit DialogPo0Whitelist(QWidget *parent = nullptr);

private:
    bool parseToken();
    std::optional<Engine::Po0Service::Options> options(bool requireToken);
    void populateSlots(int limit, int selected);
    void request(bool write);
    void display(const Engine::Po0Service::Status &status);
    void save();

    QCheckBox *enabled, *network, *beforeConnect, *beforeTest, *readFirst;
    QLineEdit *token;
    QSpinBox *interval;
    QPlainTextEdit *bases;
    QComboBox *target;
    QPushButton *query, *force;
    QLabel *summary, *notice;
    QTableWidget *table;
    QDialogButtonBox *buttons;
    QMap<int, QStringList> bound;
};

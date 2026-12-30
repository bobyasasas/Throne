#include "include/ui/setting/dialog_po0_whitelist.h"

#include <QGuiApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHostAddress>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSet>
#include <QSpinBox>
#include <QTableWidget>
#include <QThreadPool>

#include "include/database/DatabaseManager.h"
#include "include/database/ProfilesRepo.h"
#include "include/engine/services/SettingsService.h"
#include "include/global/Utils.hpp"

namespace Po0 = Engine::Po0Service;

DialogPo0Whitelist::DialogPo0Whitelist(QWidget *parent) : QDialog(parent) {
    setWindowTitle(tr("po0 Whitelist"));
    resize(720, 680);
    const auto &settings = *Configs::dataManager->settingsRepo;
    auto *layout = new QVBoxLayout(this);
    enabled = new QCheckBox(tr("Enable po0 firewall whitelist"));
    enabled->setChecked(settings.po0_enabled);
    layout->addWidget(enabled);

    auto *form = new QFormLayout;
    auto *credentials = new QHBoxLayout;
    token = new QLineEdit(settings.po0_token);
    token->setPlaceholderText(tr("Token, status URL, add URL or curl command"));
    token->setEchoMode(QLineEdit::Password);
    auto *show = new QPushButton(tr("Show"));
    show->setCheckable(true);
    connect(show, &QPushButton::toggled, this, [this, show](bool visible) {
        token->setEchoMode(visible ? QLineEdit::Normal : QLineEdit::Password);
        show->setText(visible ? tr("Hide") : tr("Show"));
    });
    auto *paste = new QPushButton(tr("Smart Paste"));
    connect(paste, &QPushButton::clicked, this, [this] {
        token->setText(QGuiApplication::clipboard()->text().trimmed());
        parseToken();
    });
    credentials->addWidget(token);
    credentials->addWidget(show);
    credentials->addWidget(paste);
    form->addRow(tr("Token"), credentials);
    bases = new QPlainTextEdit(settings.po0_api_bases.join('\n'));
    bases->setPlaceholderText(Configs::po0EffectiveBases({}).join('\n'));
    bases->setFixedHeight(3 * fontMetrics().lineSpacing() + 10);
    form->addRow(tr("Custom API URLs (optional)"), bases);
    interval = new QSpinBox;
    interval->setRange(1, 1440);
    interval->setValue(settings.po0_interval_minutes);
    interval->setSuffix(tr(" min"));
    form->addRow(tr("Keepalive interval"), interval);
    layout->addLayout(form);

    auto *checks = new QGridLayout;
    network = new QCheckBox(tr("Auto whitelist on network change"));
    beforeConnect = new QCheckBox(tr("Whitelist before connecting"));
    beforeTest = new QCheckBox(tr("Whitelist before testing"));
    readFirst = new QCheckBox(tr("Read before writing (skip if already whitelisted)"));
    network->setChecked(settings.po0_auto_on_network_change);
    beforeConnect->setChecked(settings.po0_pre_connect);
    beforeTest->setChecked(settings.po0_pre_test);
    readFirst->setChecked(settings.po0_read_before_write);
    checks->addWidget(network, 0, 0);
    checks->addWidget(beforeConnect, 0, 1);
    checks->addWidget(readFirst, 1, 0);
    checks->addWidget(beforeTest, 1, 1);
    layout->addLayout(checks);

    auto *panel = new QGroupBox(tr("Status and slot bindings"));
    auto *details = new QVBoxLayout(panel);
    auto *actions = new QHBoxLayout;
    query = new QPushButton(tr("Query Status (Read-Only)"));
    force = new QPushButton(tr("Whitelist Now (Force)"));
    force->setAutoDefault(false);
    target = new QComboBox;
    populateSlots(settings.po0_last_limit, Configs::kPo0SlotAuto);
    actions->addWidget(query);
    actions->addStretch();
    actions->addWidget(target);
    actions->addWidget(force);
    details->addLayout(actions);
    connect(query, &QPushButton::clicked, this, [this] { request(false); });
    connect(force, &QPushButton::clicked, this, [this] { request(true); });

    auto *repo = Configs::dataManager->profilesRepo.get();
    int count = 0;
    for (const auto &profile : repo->GetProfileBriefs(repo->GetAllProfileIds())) {
        if (profile.po0Slot < Configs::kPo0SlotAuto) continue;
        bound[profile.po0Slot].append(QStringLiteral("%1 (#%2)").arg(profile.name).arg(profile.id));
        ++count;
    }
    details->addWidget(new QLabel(tr("%1 bound profiles across %2 slots").arg(count).arg(bound.size())));
    summary = new QLabel;
    summary->setTextFormat(Qt::PlainText);
    summary->setWordWrap(true);
    summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
    details->addWidget(summary);
    table = new QTableWidget(0, 4);
    table->setHorizontalHeaderLabels({tr("Slot"), tr("CIDR / IP"), tr("Status"), tr("Bound Profiles")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setAlternatingRowColors(true);
    table->verticalHeader()->hide();
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    details->addWidget(table);
    layout->addWidget(panel, 1);
    notice = new QLabel;
    notice->setWordWrap(true);
    notice->setTextFormat(Qt::PlainText);
    layout->addWidget(notice);
    buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    connect(buttons, &QDialogButtonBox::accepted, this, &DialogPo0Whitelist::save);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    layout->addWidget(buttons);
    display({});
}

void DialogPo0Whitelist::populateSlots(int limit, int selected) {
    target->clear();
    for (int slot = Configs::kPo0SlotAuto; slot < Po0::SlotCount(limit); ++slot)
        target->addItem(Po0::SlotName(slot), slot);
    if (target->findData(selected) < 0) target->addItem(Po0::SlotName(selected), selected);
    target->setCurrentIndex(target->findData(selected));
}

bool DialogPo0Whitelist::parseToken() {
    const auto input = Po0::ParsePo0Input(token->text());
    if (!input) {
        notice->setText(tr("Enter a valid pgnfw_ token or firewall URL."));
        return false;
    }
    token->setText(input->token);
    if (!input->base.isEmpty()) {
        bases->setPlainText(Configs::po0EffectiveBases({}).contains(input->base) ? QString() : input->base);
        notice->setText(tr("Imported the token and API URL. Check the endpoint before sending."));
    }
    if (input->slot) populateSlots(target->count() - 1, *input->slot);
    return true;
}

std::optional<Po0::Options> DialogPo0Whitelist::options(bool requireToken) {
    if ((requireToken || !token->text().trimmed().isEmpty()) && !parseToken()) return {};
    const auto urls = Po0::ParseBases(bases->toPlainText());
    if (!urls) {
        notice->setText(tr("Enter valid HTTP or HTTPS API URLs without credentials."));
        return {};
    }
    return Po0::Options{token->text().trimmed(), *urls, readFirst->isChecked()};
}

void DialogPo0Whitelist::request(bool write) {
    const auto config = options(true);
    if (!config) return;
    const int slot = target->currentData().toInt();
    query->setEnabled(false);
    force->setEnabled(false);
    target->setEnabled(false);
    buttons->button(QDialogButtonBox::Save)->setEnabled(false);
    notice->setText(tr("Contacting the firewall…"));
    QThreadPool::globalInstance()->start([self = QPointer<DialogPo0Whitelist>(this), config, slot, write] {
        const auto result = write ? Po0::SyncSlot(*config, slot, true, 6000) : Po0::QueryStatus(*config, 6000);
        runOnUiThread([self, result] {
            if (!self) return;
            self->query->setEnabled(true);
            self->force->setEnabled(true);
            self->target->setEnabled(true);
            self->buttons->button(QDialogButtonBox::Save)->setEnabled(true);
            self->display(result);
        });
    });
}

void DialogPo0Whitelist::display(const Po0::Status &status) {
    if (status.limit > 0) populateSlots(status.limit, target->currentData().toInt());
    notice->setText(status.error);
    if (!status.enabled && status.endpoint.isEmpty()) {
        summary->setText(tr("Query status to see the current exit IP and whitelist."));
    } else {
        const auto state = !status.enabled ? tr("Unknown") : *status.enabled ? tr("Enabled") : tr("Disabled");
        summary->setText(tr("Exit IP %1   •   Firewall %2   •   Slots %3/%4\n%5")
                             .arg(status.currentIp.isEmpty() ? "—" : status.currentIp, state)
                             .arg(status.entries.size()).arg(status.limit > 0 ? QString::number(status.limit) : "—", status.endpoint));
    }
    table->setRowCount(0);
    QSet<int> shown;
    const auto add = [&](int slot, const QString &ip) {
        const int row = table->rowCount();
        table->insertRow(row);
        shown.insert(slot);
        const auto address = QHostAddress(status.currentIp);
        const bool current = address.protocol() == QAbstractSocket::IPv4Protocol && address.isInSubnet(QHostAddress(ip.section('/', 0, 0)), 24);
        const QStringList cells{slot == Configs::kPo0SlotAuto ? "FIFO" : QString("@%1").arg(slot),
                                ip.isEmpty() ? "—" : ip, current ? tr("Current Exit") : QString(), bound.value(slot).join(", ")};
        for (int column = 0; column < cells.size(); ++column) {
            auto *item = new QTableWidgetItem(cells[column]);
            item->setToolTip(cells[column].toHtmlEscaped());
            if (current) {
                auto font = item->font();
                font.setBold(true);
                item->setFont(font);
                item->setForeground(palette().brush(QPalette::Link));
            }
            table->setItem(row, column, item);
        }
    };
    for (const auto &entry : status.entries) add(entry.slot, entry.ip);
    for (int i = 0; i < target->count(); ++i) {
        const int slot = target->itemData(i).toInt();
        if (!shown.contains(slot) && (slot != Configs::kPo0SlotAuto || bound.contains(slot))) add(slot, {});
    }
    for (int slot : bound.keys()) if (!shown.contains(slot)) add(slot, {});
}

void DialogPo0Whitelist::save() {
    const auto config = options(enabled->isChecked());
    if (!config) return;
    Engine::SettingsService::ApplyResult applied;
    const auto error = Engine::SettingsService::Update([&](Configs::SettingsValues &settings) {
        settings.po0_enabled = enabled->isChecked();
        settings.po0_token = config->token;
        settings.po0_api_bases = config->bases;
        settings.po0_interval_minutes = interval->value();
        settings.po0_auto_on_network_change = network->isChecked();
        settings.po0_pre_connect = beforeConnect->isChecked();
        settings.po0_pre_test = beforeTest->isChecked();
        settings.po0_read_before_write = readFirst->isChecked();
    }, {.interactive = true}, &applied);
    if (error) {
        notice->setText(error->message);
        return;
    }
    if (applied.restartNeeded) QMessageBox::information(this, windowTitle(), tr("Reconnect to apply the updated direct routes."));
    accept();
}

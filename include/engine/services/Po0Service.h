#pragma once

#include <atomic>
#include <memory>
#include <optional>
#include <QStringList>

namespace Configs {
    class Profile;
    struct SettingsValues;
}

namespace Engine::Po0Service {
    struct Input {
        QString token;
        QString base;
        std::optional<int> slot;
    };
    std::optional<Input> ParsePo0Input(const QString &text);
    std::optional<QStringList> ParseBases(const QString &text);
    QString SlotName(int slot);
    int SlotCount(int limit);

    struct Options {
        QString token;
        QStringList bases;
        bool readBeforeWrite;
    };
    Options FromSettings(const Configs::SettingsValues &settings);
    struct Entry {
        QString ip;
        int slot;
    };
    struct Status {
        QString error;
        QString endpoint;
        QString currentIp;
        std::optional<bool> enabled;
        int limit = 0;
        QList<Entry> entries;
    };

    // Blocking. Workers receive a snapshot of the options, including unsaved dialog edits.
    Status QueryStatus(const Options &options, int timeoutMs);
    Status SyncSlot(const Options &options, int slot, bool force, int timeoutMs);
    void BeforeTests(const QList<int> &ids, const std::atomic_bool &stopped);

    // Main thread. Queues watcher changes in order on a dedicated worker.
    void UpdateWatcherForProfile(const std::shared_ptr<Configs::Profile> &profile);
}

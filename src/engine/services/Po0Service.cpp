#include "include/engine/services/Po0Service.h"

#include <QCoreApplication>
#include <QRegularExpression>
#include <QThreadPool>
#include <QUrl>

#include "include/api/RPC.h"
#include "include/database/DatabaseManager.h"
#include "include/database/ProfilesRepo.h"
#include "include/database/SettingsRepo.h"
#include "include/global/Logger.hpp"
#include "include/global/Utils.hpp"

namespace Engine::Po0Service {
    std::optional<QStringList> ParseBases(const QString &text) {
        QStringList bases;
        for (const auto &part : text.split(QRegularExpression(R"([,\s]+)"), Qt::SkipEmptyParts)) {
            QUrl url(part, QUrl::StrictMode);
            if (!url.isValid() || url.host().isEmpty() || !url.userInfo().isEmpty() ||
                (url.scheme() != "https" && url.scheme() != "http")) return {};
            auto path = url.path();
            path.remove(QRegularExpression(R"(/+$)"));
            path.remove(QRegularExpression(R"(/add$)"));
            path.remove(QRegularExpression(R"(/pgnfw_[\w.~-]+$)"));
            url.setPath(path);
            const auto base = url.toString(QUrl::RemoveQuery | QUrl::RemoveFragment | QUrl::StripTrailingSlash | QUrl::FullyEncoded);
            if (base.contains("pgnfw_")) return {};
            if (!bases.contains(base)) bases.append(base);
        }
        return bases;
    }

    std::optional<Input> ParsePo0Input(const QString &text) {
        static const QRegularExpression pattern(R"rx(^(?:(https?://[^\s"']+?)/)?(pgnfw_[a-zA-Z0-9._~-]+)(?:/add)?/?(?:(?:@|\?slot=)(\d+))?$)rx");
        auto value = text.trimmed();
        if (value.startsWith("curl ")) {
            static const QRegularExpression url(R"rx(https?://[^\s"']+/pgnfw_[^\s"']+)rx");
            value = url.match(value).captured();
        }
        const auto match = pattern.match(value);
        if (!match.hasMatch()) return {};
        Input result{match.captured(2)};
        if (!match.captured(1).isEmpty()) {
            auto bases = ParseBases(match.captured(1));
            if (!bases || bases->size() != 1) return {};
            result.base = bases->first();
        }
        if (!match.captured(3).isEmpty()) {
            bool ok;
            result.slot = match.captured(3).toInt(&ok);
            if (!ok) return {};
        }
        return result;
    }

    QString SlotName(int slot) {
        if (slot == Configs::kPo0SlotUnbound) return QCoreApplication::translate("Po0Service", "Unbound");
        if (slot == Configs::kPo0SlotAuto) return QCoreApplication::translate("Po0Service", "Auto (FIFO)");
        return QCoreApplication::translate("Po0Service", "Fixed Slot @%1").arg(slot);
    }

    int SlotCount(int limit) {
        // Bound widget creation even for a corrupt database or a hostile custom server.
        return qBound(5, limit, 4096);
    }

    Options FromSettings(const Configs::SettingsValues &settings) {
        return {settings.po0_token.trimmed(), settings.po0_api_bases, settings.po0_read_before_write};
    }

    namespace {
        void credentials(auto &request, const Options &options) {
            request.token = options.token.toStdString();
            for (const auto &base : options.bases) request.api_bases.push_back(base.toStdString());
        }

        Status decode(const auto &response, bool ok) {
            Status status;
            if (!ok) {
                status.error = QCoreApplication::translate("Po0Service", "Core unavailable or request timed out.");
                return status;
            }
            status.error = QString::fromStdString(response.error.value_or("")).left(500);
            status.endpoint = QString::fromStdString(response.endpoint_used.value_or(""));
            status.currentIp = QString::fromStdString(response.current_ip.value_or(""));
            status.limit = response.limit.value_or(0);
            for (const auto &entry : response.entries) {
                status.entries.append({QString::fromStdString(entry.ip.value_or("")), entry.slot.value_or(Configs::kPo0SlotAuto)});
            }
            if (status.limit > 0) runOnUiThread([limit = qMax(5, status.limit)] {
                auto &settings = *Configs::dataManager->settingsRepo;
                if (!settings.prepare_exit && settings.po0_last_limit != limit) {
                    settings.po0_last_limit = limit;
                    settings.Save();
                }
            });
            return status;
        }
    }

    Status QueryStatus(const Options &options, int timeoutMs) {
        libcore::Po0StatusReq request;
        credentials(request, options);
        bool ok = false;
        const auto reply = API::defaultClient->Po0Status(&ok, request, timeoutMs);
        auto status = decode(reply, ok);
        status.enabled = reply.firewall_enabled;
        return status;
    }

    Status SyncSlot(const Options &options, int slot, bool force, int timeoutMs) {
        libcore::Po0SyncReq request;
        credentials(request, options);
        request.slot = slot;
        request.force = force;
        request.read_before_write = options.readBeforeWrite;
        bool ok = false;
        const auto reply = API::defaultClient->Po0Sync(&ok, request, timeoutMs);
        auto status = decode(reply, ok);
        const auto prefix = QStringLiteral("[po0] %1 — ").arg(SlotName(slot));
        if (!status.error.isEmpty()) {
            if (reply.firewall_disabled.value_or(false)) status.enabled = false;
            LOG_WARN(prefix + status.error);
        } else {
            status.enabled = true;
            LOG_INFO(prefix + (reply.skipped_write.value_or(false) ? "already whitelisted" : "whitelisted"));
        }
        return status;
    }

    void BeforeTests(const QList<int> &ids, const std::atomic_bool &stopped) {
        Options options{};
        if (!runOnUiThreadAndWait([&] {
            const auto &settings = *Configs::dataManager->settingsRepo;
            if (settings.po0_enabled && settings.po0_pre_test) options = FromSettings(settings);
        }, 1000) || options.token.isEmpty()) return;
        const auto &repo = Configs::dataManager->profilesRepo;
        QList<int> targets;
        QList<int> members;
        for (const auto &profile : repo->GetProfileBriefs(ids)) {
            if (profile.po0Slot >= Configs::kPo0SlotAuto && !targets.contains(profile.po0Slot)) targets.append(profile.po0Slot);
            if (profile.type == "chain") {
                if (const auto path = repo->GetProfile(profile.id); path && path->Chain()) members.append(path->Chain()->list);
            }
        }
        for (const auto &member : repo->GetProfileBriefs(members)) {
            if (member.po0Slot >= Configs::kPo0SlotAuto && !targets.contains(member.po0Slot)) targets.append(member.po0Slot);
        }
        for (const int slot : targets) {
            if (stopped.load()) break;
            SyncSlot(options, slot, false, 6000);
        }
    }

    void UpdateWatcherForProfile(const std::shared_ptr<Configs::Profile> &profile) {
        const auto &settings = *Configs::dataManager->settingsRepo;
        libcore::Po0WatchReq request;
        const int slot = profile ? profile->po0_slot : Configs::kPo0SlotUnbound;
        const bool active = settings.po0_enabled && !settings.po0_token.trimmed().isEmpty() && slot >= Configs::kPo0SlotAuto;
        request.enabled = active;
        if (active) {
            credentials(request, FromSettings(settings));
            request.slot = slot;
            request.interval_minutes = settings.po0_interval_minutes;
            request.auto_on_network_change = settings.po0_auto_on_network_change;
            request.read_before_write = settings.po0_read_before_write;
        }
        // Avoid sending any new RPCs for users who have never enabled the feature.
        static bool watching = false;
        if (!active && !watching) return;
        watching = active;
        static QThreadPool queue;
        queue.setMaxThreadCount(1);
        queue.start([request] {
            if (!API::defaultClient || !API::defaultClient->IsConnected()) return;
            bool ok = false;
            const auto reply = API::defaultClient->Po0ConfigureWatch(&ok, request, 2000);
            if (!ok || !reply.error.value_or("").empty()) LOG_WARN("[po0] Could not configure whitelist keepalive");
        });
    }
}

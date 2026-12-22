// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#include "firewalldzonejob.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusPendingReply>

namespace
{
const QString BUS = QStringLiteral("org.fedoraproject.FirewallD1");
const QString PATH = QStringLiteral("/org/fedoraproject/FirewallD1");
const QString CONFIG_PATH = QStringLiteral("/org/fedoraproject/FirewallD1/config");
const QString MAIN_INTERFACE = QStringLiteral("org.fedoraproject.FirewallD1");
const QString ZONE_INTERFACE = QStringLiteral("org.fedoraproject.FirewallD1.zone");
const QString CONFIG_INTERFACE = QStringLiteral("org.fedoraproject.FirewallD1.config");
const QString CONFIG_ZONE_INTERFACE = QStringLiteral("org.fedoraproject.FirewallD1.config.zone");

enum {
    DBUSFIREWALLDERROR = KJob::UserDefinedError,
};

QStringList toStringList(const QVariant &value)
{
    if (!value.isValid()) {
        return {};
    }
    if (value.metaType().id() == qMetaTypeId<QStringList>()) {
        return value.toStringList();
    }
    if (value.metaType().id() == qMetaTypeId<QDBusArgument>()) {
        QStringList result;
        const QDBusArgument argument = qvariant_cast<QDBusArgument>(value);
        argument.beginArray();
        while (!argument.atEnd()) {
            QString entry;
            argument >> entry;
            result.append(entry);
        }
        argument.endArray();
        return result;
    }
    if (value.canConvert<QStringList>()) {
        return value.toStringList();
    }
    return {};
}

QStringList toPortList(const QVariant &value)
{
    if (!value.isValid()) {
        return {};
    }

    QStringList result;
    if (value.metaType().id() == qMetaTypeId<QDBusArgument>()) {
        const QDBusArgument argument = qvariant_cast<QDBusArgument>(value);
        argument.beginArray();
        while (!argument.atEnd()) {
            argument.beginStructure();
            QString port;
            QString protocol;
            argument >> port >> protocol;
            argument.endStructure();
            if (!protocol.isEmpty()) {
                result.append(port + QLatin1Char('/') + protocol);
            } else {
                result.append(port);
            }
        }
        argument.endArray();
    } else if (value.canConvert<QVariantList>()) {
        const QVariantList entries = value.toList();
        for (const QVariant &entry : entries) {
            if (entry.metaType().id() == qMetaTypeId<QDBusArgument>()) {
                const QDBusArgument argument = qvariant_cast<QDBusArgument>(entry);
                argument.beginStructure();
                QString port;
                QString protocol;
                argument >> port >> protocol;
                argument.endStructure();
                if (!protocol.isEmpty()) {
                    result.append(port + QLatin1Char('/') + protocol);
                } else {
                    result.append(port);
                }
            } else if (entry.canConvert<QVariantList>()) {
                const QVariantList pair = entry.toList();
                if (pair.size() >= 2) {
                    result.append(pair.at(0).toString() + QLatin1Char('/') + pair.at(1).toString());
                } else if (!pair.isEmpty()) {
                    result.append(pair.at(0).toString());
                }
            }
        }
    }
    return result;
}

ZoneSettings parseSettings(const QString &name, const QVariantMap &map, bool isDefault)
{
    ZoneSettings settings;
    settings.name = name;
    settings.description = map.value(QStringLiteral("description")).toString();
    settings.target = map.value(QStringLiteral("target")).toString();
    if (settings.target.isEmpty() || settings.target == QLatin1String("%%REJECT%%")) {
        settings.target = settings.target.isEmpty() ? QStringLiteral("default") : QStringLiteral("REJECT");
    }
    settings.services = toStringList(map.value(QStringLiteral("services")));
    settings.ports = toPortList(map.value(QStringLiteral("ports")));
    settings.protocols = toStringList(map.value(QStringLiteral("protocols")));
    settings.interfaces = toStringList(map.value(QStringLiteral("interfaces")));
    settings.sources = toStringList(map.value(QStringLiteral("sources")));
    settings.isDefault = isDefault;
    return settings;
}

} // namespace

FirewalldZoneJob::FirewalldZoneJob(Operation operation, const QString &zoneName, const QString &value, const QByteArray &method, const QVariantList &args)
    : KJob()
    , m_operation(operation)
    , m_zoneName(zoneName)
    , m_value(value)
    , m_method(method)
    , m_args(args)
{
}

void FirewalldZoneJob::callAsync(const QString &path,
                                 const QString &interface,
                                 const QString &method,
                                 const QVariantList &args,
                                 const std::function<void(QDBusPendingCallWatcher *)> &handler)
{
    QDBusMessage message = QDBusMessage::createMethodCall(BUS, path, interface, method);
    if (!args.isEmpty()) {
        message.setArguments(args);
    }
    auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [handler](QDBusPendingCallWatcher *finishedWatcher) {
        finishedWatcher->deleteLater();
        handler(finishedWatcher);
    });
}

void FirewalldZoneJob::failWith(const QString &message)
{
    if (m_failed) {
        return;
    }
    m_failed = true;
    setErrorText(message);
    setError(DBUSFIREWALLDERROR);
    emitResult();
}

void FirewalldZoneJob::start()
{
    switch (m_operation) {
    case QueryZones:
        startQueryZones();
        break;
    case ModifyZone:
        startMutation();
        break;
    case AddZone:
    case RemoveZone:
    case SetDefaultZone:
    case SetZoneTarget:
    case SetZoneDescription:
        startMutation();
        break;
    }
}

void FirewalldZoneJob::startQueryZones()
{
    m_pendingCalls = 2;

    callAsync(PATH, ZONE_INTERFACE, QStringLiteral("getZones"), {}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<QStringList> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        m_zoneNames = reply.value();
        if (--m_pendingCalls == 0) {
            fetchZoneSettings();
        }
    });

    callAsync(PATH, MAIN_INTERFACE, QStringLiteral("getDefaultZone"), {}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<QString> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        m_defaultZone = reply.value();
        if (--m_pendingCalls == 0) {
            fetchZoneSettings();
        }
    });
}

void FirewalldZoneJob::fetchZoneSettings()
{
    m_zones.clear();
    m_zones.reserve(m_zoneNames.size());
    for (const QString &name : std::as_const(m_zoneNames)) {
        ZoneSettings settings;
        settings.name = name;
        settings.isDefault = name == m_defaultZone;
        m_zones.append(settings);
    }

    if (m_zoneNames.isEmpty()) {
        emitResult();
        return;
    }

    m_pendingCalls = m_zoneNames.size();
    for (int i = 0; i < m_zoneNames.size(); ++i) {
        callAsync(PATH, ZONE_INTERFACE, QStringLiteral("getZoneSettings2"), {m_zoneNames.at(i)}, [this, i](QDBusPendingCallWatcher *watcher) {
            if (m_failed) {
                return;
            }
            QDBusPendingReply<QVariantMap> reply = *watcher;
            if (reply.isError()) {
                failWith(reply.error().message());
                return;
            }
            const ZoneSettings settings = parseSettings(m_zones.at(i).name, reply.value(), m_zones.at(i).isDefault);
            m_zones[i] = settings;
            if (--m_pendingCalls == 0) {
                emitResult();
            }
        });
    }
}

void FirewalldZoneJob::startMutation()
{
    if (m_operation == ModifyZone) {
        callAsync(PATH, ZONE_INTERFACE, QString::fromLatin1(m_method), m_args, [this](QDBusPendingCallWatcher *watcher) {
            if (m_failed) {
                return;
            }
            QDBusPendingReply<QString> reply = *watcher;
            if (reply.isError()) {
                failWith(reply.error().message());
                return;
            }
            emitResult();
        });
        return;
    }

    // Permanent config operations are followed by a reload, which would discard
    // runtime-only changes. Persist them first so they are not lost.
    callAsync(PATH, MAIN_INTERFACE, QStringLiteral("runtimeToPermanent"), {}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }

        switch (m_operation) {
        case AddZone:
            startAddZone();
            break;
        case RemoveZone:
            startRemoveZone();
            break;
        case SetDefaultZone:
            callAsync(PATH, MAIN_INTERFACE, QStringLiteral("setDefaultZone"), {m_zoneName}, [this](QDBusPendingCallWatcher *watcher) {
                if (m_failed) {
                    return;
                }
                QDBusPendingReply<> reply = *watcher;
                if (reply.isError()) {
                    failWith(reply.error().message());
                    return;
                }
                emitResult();
            });
            break;
        case SetZoneTarget:
            startSetZoneSetting(QStringLiteral("target"), m_value);
            break;
        case SetZoneDescription:
            startSetZoneSetting(QStringLiteral("description"), m_value);
            break;
        default:
            emitResult();
            break;
        }
    });
}

void FirewalldZoneJob::startAddZone()
{
    QVariantMap settings;
    settings.insert(QStringLiteral("description"), m_value);
    settings.insert(QStringLiteral("target"), QStringLiteral("default"));

    callAsync(CONFIG_PATH, CONFIG_INTERFACE, QStringLiteral("addZone2"), {m_zoneName, settings}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        startReload();
    });
}

void FirewalldZoneJob::startRemoveZone()
{
    callAsync(CONFIG_PATH, CONFIG_INTERFACE, QStringLiteral("getZoneByName"), {m_zoneName}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        const QString zonePath = reply.value().path();
        callAsync(zonePath, CONFIG_ZONE_INTERFACE, QStringLiteral("remove"), {}, [this](QDBusPendingCallWatcher *watcher) {
            if (m_failed) {
                return;
            }
            QDBusPendingReply<> reply = *watcher;
            if (reply.isError()) {
                failWith(reply.error().message());
                return;
            }
            startReload();
        });
    });
}

void FirewalldZoneJob::startSetZoneSetting(const QString &key, const QString &value)
{
    callAsync(CONFIG_PATH, CONFIG_INTERFACE, QStringLiteral("getZoneByName"), {m_zoneName}, [this, key, value](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<QDBusObjectPath> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        const QString zonePath = reply.value().path();
        QVariantMap settings;
        settings.insert(key, key == QLatin1String("target") && value == QLatin1String("REJECT") ? QStringLiteral("%%REJECT%%") : value);
        callAsync(zonePath, CONFIG_ZONE_INTERFACE, QStringLiteral("update2"), {settings}, [this](QDBusPendingCallWatcher *watcher) {
            if (m_failed) {
                return;
            }
            QDBusPendingReply<> reply = *watcher;
            if (reply.isError()) {
                failWith(reply.error().message());
                return;
            }
            startReload();
        });
    });
}

void FirewalldZoneJob::startReload()
{
    callAsync(PATH, MAIN_INTERFACE, QStringLiteral("reload"), {}, [this](QDBusPendingCallWatcher *watcher) {
        if (m_failed) {
            return;
        }
        QDBusPendingReply<> reply = *watcher;
        if (reply.isError()) {
            failWith(reply.error().message());
            return;
        }
        emitResult();
    });
}

QList<ZoneSettings> FirewalldZoneJob::zones() const
{
    return m_zones;
}

QString FirewalldZoneJob::zoneName() const
{
    return m_zoneName;
}

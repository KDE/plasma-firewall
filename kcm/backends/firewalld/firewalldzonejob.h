// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#ifndef FIREWALLDZONEJOB_H
#define FIREWALLDZONEJOB_H

#include <KJob>
#include <QDBusPendingCallWatcher>
#include <QList>
#include <QVariantList>

#include <functional>

#include "zone.h"

class FirewalldZoneJob : public KJob
{
    Q_OBJECT

public:
    enum Operation {
        QueryZones,
        AddZone,
        RemoveZone,
        SetDefaultZone,
        SetZoneTarget,
        SetZoneDescription,
        ModifyZone,
    };

    explicit FirewalldZoneJob(Operation operation,
                              const QString &zoneName = QString(),
                              const QString &value = QString(),
                              const QByteArray &method = QByteArray(),
                              const QVariantList &args = {});

    void start() override;

    QList<ZoneSettings> zones() const;
    QString zoneName() const;

private:
    void callAsync(const QString &path,
                   const QString &interface,
                   const QString &method,
                   const QVariantList &args,
                   const std::function<void(QDBusPendingCallWatcher *)> &handler);
    void failWith(const QString &message);
    void startQueryZones();
    void fetchZoneSettings();
    void startMutation();
    void startAddZone();
    void startRemoveZone();
    void startSetZoneSetting(const QString &key, const QString &value);
    void startReload();

    Operation m_operation;
    QString m_zoneName;
    QString m_value;
    QByteArray m_method;
    QVariantList m_args;

    QList<ZoneSettings> m_zones;
    QStringList m_zoneNames;
    QString m_defaultZone;
    int m_pendingCalls = 0;
    bool m_failed = false;
};

#endif

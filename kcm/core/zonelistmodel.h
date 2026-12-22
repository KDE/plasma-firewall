// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#pragma once

#include <kcm_firewall_core_export.h>

#include <QAbstractListModel>
#include <QList>

#include "zone.h"

class KCM_FIREWALL_CORE_EXPORT ZoneListModel : public QAbstractListModel
{
    Q_OBJECT
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)

public:
    enum Roles {
        NameRole = Qt::UserRole + 1,
        DescriptionRole,
        TargetRole,
        ServicesRole,
        PortsRole,
        ProtocolsRole,
        InterfacesRole,
        SourcesRole,
        DefaultZoneRole,
    };
    Q_ENUM(Roles)

    explicit ZoneListModel(QObject *parent = nullptr);

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    Q_INVOKABLE Zone *zoneAt(int row) const;
    Q_INVOKABLE int indexOfZone(const QString &name) const;

    void setZones(const QList<ZoneSettings> &zones);

Q_SIGNALS:
    void countChanged();

private:
    QList<Zone *> m_zones;
};

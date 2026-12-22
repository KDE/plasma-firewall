// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#include "zonelistmodel.h"

#include <QHash>

ZoneListModel::ZoneListModel(QObject *parent)
    : QAbstractListModel(parent)
{
}

int ZoneListModel::rowCount(const QModelIndex &parent) const
{
    if (parent.isValid()) {
        return 0;
    }
    return m_zones.count();
}

QVariant ZoneListModel::data(const QModelIndex &index, int role) const
{
    if (!checkIndex(index, QAbstractItemModel::CheckIndexOption::IndexIsValid | QAbstractItemModel::CheckIndexOption::ParentIsInvalid)) {
        return {};
    }

    const Zone *zone = m_zones.at(index.row());
    switch (role) {
    case NameRole:
        return zone->name();
    case DescriptionRole:
        return zone->description();
    case TargetRole:
        return zone->target();
    case ServicesRole:
        return zone->services();
    case PortsRole:
        return zone->ports();
    case ProtocolsRole:
        return zone->protocols();
    case InterfacesRole:
        return zone->interfaces();
    case SourcesRole:
        return zone->sources();
    case DefaultZoneRole:
        return zone->isDefault();
    default:
        return {};
    }
}

QHash<int, QByteArray> ZoneListModel::roleNames() const
{
    return {
        {NameRole, "name"},
        {DescriptionRole, "description"},
        {TargetRole, "target"},
        {ServicesRole, "services"},
        {PortsRole, "ports"},
        {ProtocolsRole, "protocols"},
        {InterfacesRole, "interfaces"},
        {SourcesRole, "sources"},
        {DefaultZoneRole, "defaultZone"},
    };
}

Zone *ZoneListModel::zoneAt(int row) const
{
    if (row < 0 || row >= m_zones.count()) {
        return nullptr;
    }
    return m_zones.at(row);
}

int ZoneListModel::indexOfZone(const QString &name) const
{
    for (int i = 0; i < m_zones.count(); ++i) {
        if (m_zones.at(i)->name() == name) {
            return i;
        }
    }
    return -1;
}

void ZoneListModel::setZones(const QList<ZoneSettings> &zones)
{
    QHash<QString, Zone *> existing;
    for (Zone *zone : std::as_const(m_zones)) {
        existing.insert(zone->name(), zone);
    }

    QList<Zone *> newZones;
    newZones.reserve(zones.count());

    for (const ZoneSettings &settings : zones) {
        if (Zone *zone = existing.take(settings.name)) {
            zone->applySettings(settings);
            newZones.append(zone);
        } else {
            newZones.append(new Zone(settings, this));
        }
    }

    beginResetModel();
    m_zones = newZones;
    endResetModel();
    qDeleteAll(existing);
    Q_EMIT countChanged();
}

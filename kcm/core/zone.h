// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#pragma once

#include <kcm_firewall_core_export.h>

#include <QObject>
#include <QString>
#include <QStringList>

struct ZoneSettings {
    QString name;
    QString description;
    QString target = QStringLiteral("default");
    QStringList services;
    QStringList ports;
    QStringList protocols;
    QStringList interfaces;
    QStringList sources;
    bool isDefault = false;
};

class KCM_FIREWALL_CORE_EXPORT Zone : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString name READ name CONSTANT)
    Q_PROPERTY(QString description READ description NOTIFY descriptionChanged)
    Q_PROPERTY(QString target READ target NOTIFY targetChanged)
    Q_PROPERTY(QStringList services READ services NOTIFY servicesChanged)
    Q_PROPERTY(QStringList ports READ ports NOTIFY portsChanged)
    Q_PROPERTY(QStringList protocols READ protocols NOTIFY protocolsChanged)
    Q_PROPERTY(QStringList interfaces READ interfaces NOTIFY interfacesChanged)
    Q_PROPERTY(QStringList sources READ sources NOTIFY sourcesChanged)
    Q_PROPERTY(bool defaultZone READ isDefault NOTIFY defaultZoneChanged)

public:
    explicit Zone(const ZoneSettings &settings, QObject *parent = nullptr);

    void applySettings(const ZoneSettings &settings);

    QString name() const;
    QString description() const;
    QString target() const;
    QStringList services() const;
    QStringList ports() const;
    QStringList protocols() const;
    QStringList interfaces() const;
    QStringList sources() const;
    bool isDefault() const;

Q_SIGNALS:
    void descriptionChanged();
    void targetChanged();
    void servicesChanged();
    void portsChanged();
    void protocolsChanged();
    void interfacesChanged();
    void sourcesChanged();
    void defaultZoneChanged();

private:
    QString m_name;
    QString m_description;
    QString m_target;
    QStringList m_services;
    QStringList m_ports;
    QStringList m_protocols;
    QStringList m_interfaces;
    QStringList m_sources;
    bool m_isDefault = false;
};

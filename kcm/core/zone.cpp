// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#include "zone.h"

Zone::Zone(const ZoneSettings &settings, QObject *parent)
    : QObject(parent)
    , m_name(settings.name)
{
    applySettings(settings);
}

void Zone::applySettings(const ZoneSettings &settings)
{
    if (m_description != settings.description) {
        m_description = settings.description;
        Q_EMIT descriptionChanged();
    }
    if (m_target != settings.target) {
        m_target = settings.target;
        Q_EMIT targetChanged();
    }
    if (m_services != settings.services) {
        m_services = settings.services;
        Q_EMIT servicesChanged();
    }
    if (m_ports != settings.ports) {
        m_ports = settings.ports;
        Q_EMIT portsChanged();
    }
    if (m_protocols != settings.protocols) {
        m_protocols = settings.protocols;
        Q_EMIT protocolsChanged();
    }
    if (m_interfaces != settings.interfaces) {
        m_interfaces = settings.interfaces;
        Q_EMIT interfacesChanged();
    }
    if (m_sources != settings.sources) {
        m_sources = settings.sources;
        Q_EMIT sourcesChanged();
    }
    if (m_isDefault != settings.isDefault) {
        m_isDefault = settings.isDefault;
        Q_EMIT defaultZoneChanged();
    }
}

QString Zone::name() const
{
    return m_name;
}

QString Zone::description() const
{
    return m_description;
}

QString Zone::target() const
{
    return m_target;
}

QStringList Zone::services() const
{
    return m_services;
}

QStringList Zone::ports() const
{
    return m_ports;
}

QStringList Zone::protocols() const
{
    return m_protocols;
}

QStringList Zone::interfaces() const
{
    return m_interfaces;
}

QStringList Zone::sources() const
{
    return m_sources;
}

bool Zone::isDefault() const
{
    return m_isDefault;
}

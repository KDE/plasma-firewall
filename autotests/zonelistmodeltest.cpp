// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

#include "zonelistmodel.h"

#include <QSignalSpy>
#include <QTest>

class ZoneListModelTest : public QObject
{
    Q_OBJECT

private slots:
    void exposesZoneSettings();
    void updatesExistingZonesInPlace();
};

void ZoneListModelTest::exposesZoneSettings()
{
    ZoneListModel model;
    QSignalSpy countSpy(&model, &ZoneListModel::countChanged);

    ZoneSettings publicZone;
    publicZone.name = QStringLiteral("public");
    publicZone.description = QStringLiteral("Public zone");
    publicZone.target = QStringLiteral("default");
    publicZone.services = {QStringLiteral("ssh")};
    publicZone.ports = {QStringLiteral("8080/tcp")};
    publicZone.protocols = {QStringLiteral("icmp")};
    publicZone.interfaces = {QStringLiteral("eth0")};
    publicZone.sources = {QStringLiteral("192.0.2.0/24")};
    publicZone.isDefault = true;

    ZoneSettings workZone;
    workZone.name = QStringLiteral("work");

    model.setZones({publicZone, workZone});

    QCOMPARE(model.rowCount(), 2);
    QCOMPARE(countSpy.count(), 1);
    QCOMPARE(model.roleNames().value(ZoneListModel::NameRole), QByteArray("name"));
    QCOMPARE(model.data(model.index(0), ZoneListModel::NameRole).toString(), QStringLiteral("public"));
    QCOMPARE(model.data(model.index(0), ZoneListModel::ServicesRole).toStringList(), QStringList({QStringLiteral("ssh")}));
    QCOMPARE(model.data(model.index(0), ZoneListModel::DefaultZoneRole).toBool(), true);
    QCOMPARE(model.data(model.index(1), ZoneListModel::DefaultZoneRole).toBool(), false);
    QCOMPARE(model.indexOfZone(QStringLiteral("work")), 1);
    QCOMPARE(model.indexOfZone(QStringLiteral("missing")), -1);
    QVERIFY(model.zoneAt(0) != nullptr);
    QCOMPARE(model.zoneAt(0)->name(), QStringLiteral("public"));
    QVERIFY(model.zoneAt(2) == nullptr);
}

void ZoneListModelTest::updatesExistingZonesInPlace()
{
    ZoneListModel model;

    ZoneSettings publicZone;
    publicZone.name = QStringLiteral("public");
    publicZone.services = {QStringLiteral("ssh")};
    model.setZones({publicZone});

    Zone *originalZone = model.zoneAt(0);
    QVERIFY(originalZone != nullptr);
    QSignalSpy servicesSpy(originalZone, &Zone::servicesChanged);

    ZoneSettings updatedZone;
    updatedZone.name = QStringLiteral("public");
    updatedZone.services = {QStringLiteral("ssh"), QStringLiteral("https")};
    model.setZones({updatedZone});

    QCOMPARE(model.zoneAt(0), originalZone);
    QCOMPARE(originalZone->services(), QStringList({QStringLiteral("ssh"), QStringLiteral("https")}));
    QCOMPARE(servicesSpy.count(), 1);
}

QTEST_MAIN(ZoneListModelTest)
#include "zonelistmodeltest.moc"

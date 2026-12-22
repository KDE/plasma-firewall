// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only OR LicenseRef-KDE-Accepted-GPL
// SPDX-FileCopyrightText: 2026 Guo Yunhe <i@guoyunhe.me>

import QtQuick
import QtQuick.Layouts 1.3
import QtQuick.Controls as QQC2

import org.kde.kcmutils as KCMUtils
import org.kde.kirigami 2.20 as Kirigami

import org.kcm.firewall 1.0

KCMUtils.AbstractKCM {
    id: root

    framedView: false
    title: i18n("Firewalld Zones")

    implicitWidth: Kirigami.Units.gridUnit * 48
    implicitHeight: Kirigami.Units.gridUnit * 30

    property var selectedZone: null
    property string selectedZoneName: ""
    property QtObject activeJob: null
    property var availableServices: []
    property var availableInterfaces: []

    readonly property bool busy: activeJob !== null
    readonly property var targetChoices: [
        { text: i18n("Default"), data: "default" },
        { text: i18n("Accept"), data: "ACCEPT" },
        { text: i18n("Reject"), data: "REJECT" },
        { text: i18n("Drop"), data: "DROP" }
    ]

    function selectZone(index) {
        if (index < 0 || index >= kcm.client.zonesModel.count) {
            selectedZone = null;
            selectedZoneName = "";
            return;
        }
        zoneList.currentIndex = index;
        selectedZone = kcm.client.zonesModel.zoneAt(index);
        selectedZoneName = selectedZone ? selectedZone.name : "";
    }

    function syncSelection() {
        if (kcm.client.zonesModel.count === 0) {
            selectedZone = null;
            selectedZoneName = "";
            return;
        }

        let index = selectedZoneName.length > 0 ? kcm.client.zonesModel.indexOfZone(selectedZoneName) : -1;
        if (index < 0) {
            for (let i = 0; i < kcm.client.zonesModel.count; ++i) {
                const zone = kcm.client.zonesModel.zoneAt(i);
                if (zone && zone.defaultZone) {
                    index = i;
                    break;
                }
            }
        }
        if (index < 0) {
            index = 0;
        }
        selectZone(index);
    }

    function runJob(job, errorPrefix, markNeedsSave) {
        if (!job) {
            errorMessage.text = i18n("Please restart Plasma Firewall, the backend disconnected.");
            errorMessage.visible = true;
            return false;
        }

        activeJob = job;
        if (markNeedsSave) {
            kcm.needsSave = true;
        }
        job.result.connect(function () {
            if (root.activeJob === job) {
                root.activeJob = null;
            }
            if (job.error && job.error !== 4) {
                root.errorMessage.text = i18n("%1: %2", errorPrefix, job.errorString);
                root.errorMessage.visible = true;
            } else {
                root.errorMessage.visible = false;
            }
        });
        return true;
    }

    Connections {
        target: kcm.client
        function onKnownApplicationsChanged() {
            root.availableServices = kcm.client.knownApplications();
        }
    }

    Connections {
        target: kcm.client.zonesModel
        function onModelReset() {
            root.syncSelection();
        }
    }

    Component.onCompleted: {
        root.availableServices = kcm.client.knownApplications();
        const interfaces = kcm.client.knownInterfaces();
        if (interfaces.length > 0) {
            interfaces.shift();
        }
        root.availableInterfaces = interfaces;
        kcm.client.refreshZones();
    }

    Timer {
        interval: 2000
        running: true
        onTriggered: {
            console.warn("TEST select index 1, count=" + kcm.client.zonesModel.count);
            root.selectZone(1);
        }
    }

    header: ColumnLayout {
        Kirigami.InlineMessage {
            id: errorMessage
            Layout.fillWidth: true
            type: Kirigami.MessageType.Error
            showCloseButton: true
        }

        QQC2.Label {
            visible: root.selectedZone !== null && root.selectedZone.defaultZone
            text: i18n("This is the default zone.")
            opacity: 0.7
        }
    }

    RowLayout {
        anchors.fill: parent
        spacing: 0

        ListView {
            id: zoneList
            Layout.preferredWidth: Kirigami.Units.gridUnit * 14
            Layout.fillHeight: true
            clip: true
            model: kcm.client.zonesModel
            currentIndex: -1

            delegate: QQC2.ItemDelegate {
                required property string name
                required property bool defaultZone

                width: zoneList.width
                text: name
                highlighted: ListView.isCurrentItem
                onClicked: root.selectZone(index)

                contentItem: RowLayout {
                    spacing: Kirigami.Units.smallSpacing
                    QQC2.Label {
                        Layout.fillWidth: true
                        text: name
                        elide: Text.ElideRight
                    }
                    QQC2.Label {
                        visible: defaultZone
                        text: i18n("Default")
                        font: Kirigami.Theme.smallFont
                        color: Kirigami.Theme.disabledTextColor
                    }
                }
            }
        }

        QQC2.ToolSeparator {
            orientation: Qt.Vertical
            Layout.fillHeight: true
        }

        QQC2.ScrollView {
            Layout.fillWidth: true
            Layout.fillHeight: true
            contentWidth: availableWidth
            clip: true

            ColumnLayout {
                id: zoneDetails
                width: parent.width
                enabled: root.selectedZone !== null && !root.busy
                visible: root.selectedZone !== null
                spacing: Kirigami.Units.smallSpacing

                QQC2.Label {
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.smallSpacing
                    text: root.selectedZone ? root.selectedZone.name : ""
                    font.bold: true
                    font.pointSize: Kirigami.Theme.defaultFont.pointSize * 1.2
                    elide: Text.ElideRight
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing

                    QQC2.Label {
                        Layout.fillWidth: true
                        visible: root.selectedZone !== null && root.selectedZone.description.length > 0
                        text: root.selectedZone ? root.selectedZone.description : ""
                        wrapMode: Text.Wrap
                        opacity: 0.8
                    }
                    QQC2.ToolButton {
                        icon.name: "edit-entry"
                        enabled: root.selectedZone !== null && !root.busy
                        onClicked: {
                            if (root.selectedZone) {
                                editDescriptionField.text = root.selectedZone.description;
                                editDescriptionSheet.open();
                            }
                        }
                        QQC2.ToolTip.text: i18n("Edit Description")
                        QQC2.ToolTip.visible: hovered
                        QQC2.ToolTip.delay: Kirigami.Units.toolTipDelay
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.margins: Kirigami.Units.smallSpacing

                    QQC2.Label {
                        text: i18n("Target:")
                    }
                    QQC2.ComboBox {
                        id: targetCombo
                        Layout.fillWidth: true
                        model: root.targetChoices
                        textRole: "text"
                        enabled: root.selectedZone !== null && !root.busy

                        Binding {
                            target: targetCombo
                            property: "currentIndex"
                            value: root.targetChoices.findIndex(choice => root.selectedZone
                                && choice.data.toLowerCase() === root.selectedZone.target.toLowerCase())
                        }

                        onActivated: index => {
                            if (!root.selectedZone) {
                                return;
                            }
                            const target = root.targetChoices[index].data;
                            if (target.toLowerCase() !== root.selectedZone.target.toLowerCase()) {
                                root.runJob(kcm.client.setZoneTarget(root.selectedZone.name, target),
                                            i18n("Could not change zone target"), false);
                            }
                        }
                    }
                }

                Kirigami.Separator {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                QQC2.Label {
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    text: i18n("Services")
                    font.bold: true
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    spacing: Kirigami.Units.smallSpacing

                    Repeater {
                        model: root.selectedZone ? root.selectedZone.services : []
                        delegate: QQC2.Button {
                            text: modelData
                            icon.name: "list-remove"
                            flat: true
                            onClicked: {
                                if (root.selectedZone) {
                                    root.runJob(kcm.client.removeZoneService(root.selectedZone.name, modelData),
                                                i18n("Could not remove service"), true);
                                }
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing

                    QQC2.ComboBox {
                        id: serviceCombo
                        Layout.fillWidth: true
                        model: {
                            if (!root.selectedZone) {
                                return [];
                            }
                            const used = root.selectedZone.services;
                            return root.availableServices.filter(service => used.indexOf(service) === -1);
                        }
                    }
                    QQC2.Button {
                        text: i18n("Add")
                        icon.name: "list-add"
                        enabled: serviceCombo.count > 0 && serviceCombo.currentIndex >= 0
                        onClicked: {
                            if (root.selectedZone && serviceCombo.currentIndex >= 0) {
                                const service = serviceCombo.model[serviceCombo.currentIndex];
                                root.runJob(kcm.client.addZoneService(root.selectedZone.name, service),
                                            i18n("Could not add service"), true);
                            }
                        }
                    }
                }

                Kirigami.Separator {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                QQC2.Label {
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    text: i18n("Ports")
                    font.bold: true
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    spacing: Kirigami.Units.smallSpacing

                    Repeater {
                        model: root.selectedZone ? root.selectedZone.ports : []
                        delegate: QQC2.Button {
                            text: modelData
                            icon.name: "list-remove"
                            flat: true
                            onClicked: {
                                if (root.selectedZone) {
                                    const parts = modelData.split("/");
                                    if (parts.length === 2) {
                                        root.runJob(kcm.client.removeZonePort(root.selectedZone.name, parts[0], parts[1]),
                                                    i18n("Could not remove port"), true);
                                    }
                                }
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing

                    QQC2.TextField {
                        id: portField
                        Layout.fillWidth: true
                        placeholderText: i18n("Port or range, e.g. 8080 or 8080-8090")
                        readonly property bool valid: /^[0-9]+(-[0-9]+)?$/.test(text)
                    }
                    QQC2.ComboBox {
                        id: portProtocolCombo
                        model: ["tcp", "udp"]
                    }
                    QQC2.Button {
                        text: i18n("Add")
                        icon.name: "list-add"
                        enabled: portField.valid
                        onClicked: {
                            if (root.selectedZone && portField.valid) {
                                root.runJob(kcm.client.addZonePort(root.selectedZone.name, portField.text, portProtocolCombo.model[portProtocolCombo.currentIndex]),
                                            i18n("Could not add port"), true);
                                portField.text = "";
                            }
                        }
                    }
                }

                Kirigami.Separator {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                QQC2.Label {
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    text: i18n("Protocols")
                    font.bold: true
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    spacing: Kirigami.Units.smallSpacing

                    Repeater {
                        model: root.selectedZone ? root.selectedZone.protocols : []
                        delegate: QQC2.Button {
                            text: modelData
                            icon.name: "list-remove"
                            flat: true
                            onClicked: {
                                if (root.selectedZone) {
                                    root.runJob(kcm.client.removeZoneProtocol(root.selectedZone.name, modelData),
                                                i18n("Could not remove protocol"), true);
                                }
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing

                    QQC2.TextField {
                        id: protocolField
                        Layout.fillWidth: true
                        placeholderText: i18n("Protocol, e.g. icmp")
                        readonly property bool valid: text.trim().length > 0
                    }
                    QQC2.Button {
                        text: i18n("Add")
                        icon.name: "list-add"
                        enabled: protocolField.valid
                        onClicked: {
                            if (root.selectedZone && protocolField.valid) {
                                const protocol = protocolField.text.trim();
                                root.runJob(kcm.client.addZoneProtocol(root.selectedZone.name, protocol),
                                            i18n("Could not add protocol"), true);
                                protocolField.text = "";
                            }
                        }
                    }
                }

                Kirigami.Separator {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                QQC2.Label {
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    text: i18n("Interfaces")
                    font.bold: true
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    spacing: Kirigami.Units.smallSpacing

                    Repeater {
                        model: root.selectedZone ? root.selectedZone.interfaces : []
                        delegate: QQC2.Button {
                            text: modelData
                            icon.name: "list-remove"
                            flat: true
                            onClicked: {
                                if (root.selectedZone) {
                                    root.runJob(kcm.client.removeZoneInterface(root.selectedZone.name, modelData),
                                                i18n("Could not remove interface"), true);
                                }
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing

                    QQC2.ComboBox {
                        id: interfaceCombo
                        Layout.fillWidth: true
                        model: {
                            if (!root.selectedZone) {
                                return [];
                            }
                            const used = root.selectedZone.interfaces;
                            return root.availableInterfaces.filter(interfaceName => used.indexOf(interfaceName) === -1);
                        }
                    }
                    QQC2.Button {
                        text: i18n("Add")
                        icon.name: "list-add"
                        enabled: interfaceCombo.count > 0 && interfaceCombo.currentIndex >= 0
                        onClicked: {
                            if (root.selectedZone && interfaceCombo.currentIndex >= 0) {
                                const interfaceName = interfaceCombo.model[interfaceCombo.currentIndex];
                                root.runJob(kcm.client.addZoneInterface(root.selectedZone.name, interfaceName),
                                            i18n("Could not add interface"), true);
                            }
                        }
                    }
                }

                Kirigami.Separator {
                    Layout.fillWidth: true
                    Layout.topMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing
                }

                QQC2.Label {
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    text: i18n("Sources")
                    font.bold: true
                }

                Flow {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    spacing: Kirigami.Units.smallSpacing

                    Repeater {
                        model: root.selectedZone ? root.selectedZone.sources : []
                        delegate: QQC2.Button {
                            text: modelData
                            icon.name: "list-remove"
                            flat: true
                            onClicked: {
                                if (root.selectedZone) {
                                    root.runJob(kcm.client.removeZoneSource(root.selectedZone.name, modelData),
                                                i18n("Could not remove source"), true);
                                }
                            }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    Layout.leftMargin: Kirigami.Units.smallSpacing
                    Layout.rightMargin: Kirigami.Units.smallSpacing
                    Layout.bottomMargin: Kirigami.Units.smallSpacing

                    QQC2.TextField {
                        id: sourceField
                        Layout.fillWidth: true
                        placeholderText: i18n("IP address, network, MAC, or ipset:name")
                        readonly property bool valid: text.trim().length > 0
                    }
                    QQC2.Button {
                        text: i18n("Add")
                        icon.name: "list-add"
                        enabled: sourceField.valid
                        onClicked: {
                            if (root.selectedZone && sourceField.valid) {
                                const source = sourceField.text.trim();
                                root.runJob(kcm.client.addZoneSource(root.selectedZone.name, source),
                                            i18n("Could not add source"), true);
                                sourceField.text = "";
                            }
                        }
                    }
                }
            }
        }
    }

    Kirigami.PlaceholderMessage {
        anchors.centerIn: parent
        width: parent.width - Kirigami.Units.largeSpacing * 4
        visible: kcm.client.zonesModel.count === 0 && !root.busy
        icon.name: "list-add"
        text: i18n("No firewalld zones found")
    }

    footer: RowLayout {
        QQC2.Button {
            text: i18n("New Zone…")
            icon.name: "list-add"
            enabled: !root.busy
            onClicked: addZoneSheet.open()
        }
        Item {
            Layout.fillWidth: true
        }
        InlineBusyIndicator {
            running: root.busy
        }
        QQC2.Button {
            text: i18n("Set as Default")
            enabled: root.selectedZone !== null && !root.selectedZone.defaultZone && !root.busy
            onClicked: {
                if (root.selectedZone) {
                    root.runJob(kcm.client.setDefaultZone(root.selectedZone.name),
                                i18n("Could not set default zone"), false);
                }
            }
        }
        QQC2.Button {
            text: i18n("Delete Zone")
            icon.name: "edit-delete"
            enabled: root.selectedZone !== null && !root.selectedZone.defaultZone && !root.busy
            onClicked: deleteZoneDialog.open()
        }
    }

    Kirigami.OverlaySheet {
        id: editDescriptionSheet
        parent: root.QQC2.Overlay.overlay
        title: i18n("Edit Zone Description")

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            QQC2.TextField {
                id: editDescriptionField
                Layout.fillWidth: true
                implicitWidth: Kirigami.Units.gridUnit * 20
            }
        }

        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                text: i18n("Save")
                icon.name: "document-save"
                enabled: root.selectedZone !== null && !root.busy
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.AcceptRole
            }
            onAccepted: {
                const zone = root.selectedZone;
                editDescriptionSheet.close();
                if (zone) {
                    root.runJob(kcm.client.setZoneDescription(zone.name, editDescriptionField.text.trim()),
                                i18n("Could not change zone description"), false);
                }
            }
        }
    }

    Kirigami.OverlaySheet {
        id: addZoneSheet
        parent: root.QQC2.Overlay.overlay
        title: i18n("Create New Zone")

        onVisibleChanged: {
            if (visible) {
                zoneNameField.text = "";
                zoneDescriptionField.text = "";
            }
        }

        ColumnLayout {
            spacing: Kirigami.Units.largeSpacing

            Kirigami.FormLayout {
                QQC2.TextField {
                    id: zoneNameField
                    Kirigami.FormData.label: i18n("Name:")
                    placeholderText: i18n("e.g. work")
                    readonly property bool valid: /^[A-Za-z0-9_-]+$/.test(text)
                }
                QQC2.TextField {
                    id: zoneDescriptionField
                    Kirigami.FormData.label: i18n("Description:")
                }
            }
        }

        footer: QQC2.DialogButtonBox {
            QQC2.Button {
                text: i18n("Create")
                icon.name: "document-new"
                enabled: zoneNameField.valid && !root.busy
                QQC2.DialogButtonBox.buttonRole: QQC2.DialogButtonBox.AcceptRole
            }
            onAccepted: {
                const name = zoneNameField.text.trim();
                const description = zoneDescriptionField.text.trim();
                addZoneSheet.close();
                const job = kcm.client.addZone(name, description);
                if (root.runJob(job, i18n("Could not create zone"), false)) {
                    job.result.connect(function () {
                        if (!job.error) {
                            root.selectedZoneName = name;
                            root.syncSelection();
                        }
                    });
                }
            }
        }
    }

    QQC2.Dialog {
        id: deleteZoneDialog
        parent: root.QQC2.Overlay.overlay
        title: i18n("Delete Zone")
        modal: true
        x: Math.round((parent.width - width) / 2)
        y: Math.round((parent.height - height) / 2)
        standardButtons: QQC2.Dialog.Ok | QQC2.Dialog.Cancel

        contentItem: QQC2.Label {
            text: root.selectedZone ? i18n("Delete zone “%1”?", root.selectedZone.name) : ""
            wrapMode: Text.Wrap
        }

        onAccepted: {
            if (root.selectedZone) {
                const name = root.selectedZone.name;
                const job = kcm.client.removeZone(name);
                root.selectedZoneName = "";
                root.runJob(job, i18n("Could not delete zone"), false);
            }
        }
    }
}

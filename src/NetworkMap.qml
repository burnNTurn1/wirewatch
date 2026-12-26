import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

Item {
    id: root

    required property var nodes
    required property var edges
    required property var selectedDevice
    required property color surfaceColor
    required property color borderColor
    required property color mutedColor
    required property color highColor
    required property color mediumColor
    required property color okColor
    required property bool rightToLeft
    property var formatBytesFn: function(b) { return String(b) + " B" }
    property var badgeForegroundFn: function(c) { return "#ffffff" }
    property var confidenceLabelFn: function(c) { return c }

    signal deviceClicked(string ip)

    function categoryBadge(cat) {
        if (cat === "router") return qsTr("Router")
        if (cat === "computer") return qsTr("Computer")
        if (cat === "phone") return qsTr("Phone")
        if (cat === "tv") return qsTr("TV / Media")
        if (cat === "iot") return qsTr("IoT")
        if (cat === "printer") return qsTr("Printer")
        if (cat === "server") return qsTr("Server")
        if (cat === "external") return qsTr("External")
        return qsTr("Device")
    }

    function riskLabel(risk) {
        if (risk === "suspicious") return qsTr("Suspicious")
        if (risk === "chatty_vendor") return qsTr("Vendor data")
        return qsTr("Normal")
    }

    function riskColor(risk) {
        if (risk === "suspicious") return root.highColor
        if (risk === "chatty_vendor") return root.mediumColor
        return root.okColor
    }

    // Computes a clean 3-column layout (LAN devices | Gateway | External / Vendor clouds)
    // so nodes never overlap regardless of window aspect ratio or device count.
    function computePositions(w, h) {
        const pos = {}
        if (!nodes || nodes.length === 0 || w < 120 || h < 100)
            return pos

        const lanNodes = []
        const extNodes = []
        let centerNode = null

        for (let i = 0; i < nodes.length; ++i) {
            const n = nodes[i]
            if (!centerNode && n.isGateway)
                centerNode = n
            else if (n.isLocal)
                lanNodes.push(n)
            else
                extNodes.push(n)
        }
        if (!centerNode && lanNodes.length > 0)
            centerNode = lanNodes.shift()
        else if (!centerNode && extNodes.length > 0)
            centerNode = extNodes.shift()

        const padY = 30
        const usableH = Math.max(60, h - padY * 2)

        const placeColumn = function(list, colX) {
            const n = list.length
            for (let i = 0; i < n; ++i) {
                const frac = n === 1 ? 0.5 : (i / (n - 1))
                pos[list[i].ip] = { x: colX, y: padY + frac * usableH }
            }
        }

        if (centerNode)
            pos[centerNode.ip] = { x: w * 0.50, y: h * 0.50 }
        placeColumn(lanNodes, Math.max(88, w * 0.16))
        placeColumn(extNodes, Math.min(w - 88, w * 0.84))
        return pos
    }

    readonly property var nodePositions: computePositions(mapArea.width, mapArea.height)

    onNodesChanged: edgeCanvas.requestPaint()
    onEdgesChanged: edgeCanvas.requestPaint()
    onSelectedDeviceChanged: edgeCanvas.requestPaint()

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 12

        // Interactive topology map canvas + nodes.
        Rectangle {
            Layout.fillWidth: true
            Layout.fillHeight: true
            Layout.minimumHeight: 260
            radius: theme.radius
            color: root.surfaceColor
            border.color: root.borderColor
            clip: true

            // Legend strip at top of map.
            RowLayout {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                anchors.margins: 12
                spacing: 14
                z: 5

                Label {
                    text: qsTr("Network map")
                    font.pixelSize: 13
                    font.bold: true
                }

                Repeater {
                    model: [
                        { color: theme.accent, label: qsTr("Gateway / LAN") },
                        { color: root.mediumColor, label: qsTr("Vendor data") },
                        { color: root.highColor, label: qsTr("Intrusion") }
                    ]
                    delegate: RowLayout {
                        required property var modelData
                        spacing: 5
                        Rectangle {
                            Layout.preferredWidth: 8
                            Layout.preferredHeight: 8
                            radius: 4
                            color: modelData.color
                        }
                        Label {
                            text: modelData.label
                            font.pixelSize: 11
                            color: root.mutedColor
                        }
                    }
                }

                Item { Layout.fillWidth: true }

                Label {
                    font.pixelSize: 11
                    color: root.mutedColor
                    text: qsTr("%Ln nodes", "", root.nodes.length)
                }
            }

            Label {
                anchors.centerIn: parent
                visible: root.nodes.length === 0
                color: root.mutedColor
                text: qsTr("Start a scan or open a .pcap file to map devices on your network")
            }

            // Explicit coordinate plane (stays LTR so Canvas edges match positioned node items in RTL).
            Item {
                id: mapArea
                anchors.fill: parent
                anchors.topMargin: 34
                LayoutMirroring.enabled: false
                LayoutMirroring.childrenInherit: true
                visible: root.nodes.length > 0

                onWidthChanged: edgeCanvas.requestPaint()
                onHeightChanged: edgeCanvas.requestPaint()

                Canvas {
                    id: edgeCanvas
                    anchors.fill: parent
                    onPaint: {
                        const ctx = getContext("2d")
                        ctx.clearRect(0, 0, width, height)
                        const pos = root.nodePositions
                        if (!root.edges)
                            return
                        for (let i = 0; i < root.edges.length; ++i) {
                            const e = root.edges[i]
                            const a = pos[e.srcIp]
                            const b = pos[e.dstIp]
                            if (!a || !b)
                                continue
                            ctx.save()
                            ctx.beginPath()
                            ctx.moveTo(a.x, a.y)
                            const midX = (a.x + b.x) / 2
                            ctx.bezierCurveTo(midX, a.y, midX, b.y, b.x, b.y)
                            const weight = Math.min(3.5, Math.max(1.2, Math.log(Math.max(10, e.bytes)) / 3.5))
                            ctx.lineWidth = weight
                            if (e.hasAnomaly) {
                                ctx.strokeStyle = root.highColor
                                ctx.setLineDash([5, 4])
                                ctx.globalAlpha = 0.85
                            } else if (e.hasTelemetry) {
                                ctx.strokeStyle = root.mediumColor
                                ctx.globalAlpha = 0.75
                            } else {
                                ctx.strokeStyle = root.mutedColor
                                ctx.globalAlpha = 0.35
                            }
                            ctx.stroke()
                            ctx.restore()
                        }
                    }
                }

                Repeater {
                    model: root.nodes
                    delegate: Rectangle {
                        required property var modelData
                        readonly property var pt: root.nodePositions[modelData.ip] || { x: mapArea.width / 2, y: mapArea.height / 2 }
                        readonly property bool isSelected: root.selectedDevice && root.selectedDevice.ip === modelData.ip
                        readonly property color ringColor: modelData.dataRisk === "suspicious"
                            ? root.highColor
                            : (modelData.dataRisk === "chatty_vendor"
                               ? root.mediumColor
                               : (modelData.isGateway || modelData.isLocal ? theme.accent : root.mutedColor))

                        width: modelData.isGateway ? 148 : 162
                        height: 46
                        x: Math.max(8, Math.min(mapArea.width - width - 8, pt.x - width / 2))
                        y: Math.max(6, Math.min(mapArea.height - height - 6, pt.y - height / 2))
                        radius: Math.min(6, theme.radius)
                        color: isSelected ? Qt.rgba(theme.accent.r, theme.accent.g, theme.accent.b, 0.20) : theme.background
                        border.width: isSelected ? 2 : 1
                        border.color: isSelected ? theme.accent : ringColor

                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 6
                            spacing: 1

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 4

                                Rectangle {
                                    Layout.preferredWidth: 7
                                    Layout.preferredHeight: 7
                                    radius: 4
                                    color: ringColor
                                }

                                Label {
                                    Layout.fillWidth: true
                                    font.pixelSize: 11
                                    font.bold: true
                                    elide: Text.ElideRight
                                    text: modelData.label
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 4

                                Label {
                                    Layout.fillWidth: true
                                    font.pixelSize: 10
                                    color: root.mutedColor
                                    elide: Text.ElideRight
                                    text: modelData.ip
                                }

                                Label {
                                    font.pixelSize: 9
                                    color: ringColor
                                    text: root.categoryBadge(modelData.category)
                                }
                            }
                        }

                        MouseArea {
                            anchors.fill: parent
                            cursorShape: Qt.PointingHandCursor
                            onClicked: root.deviceClicked(modelData.ip)
                        }
                    }
                }
            }
        }

        // Selected device passive fingerprint & AI guess inspector.
        Rectangle {
            objectName: "deviceInspector"
            Layout.fillWidth: true
            Layout.preferredHeight: Math.min(220, devCol.implicitHeight + 28)
            visible: root.nodes.length > 0 && root.selectedDevice && (root.selectedDevice.ip || "") !== ""
            radius: theme.radius
            color: root.surfaceColor
            border.color: root.borderColor

            Flickable {
                anchors.fill: parent
                anchors.margins: 14
                clip: true
                contentWidth: width
                contentHeight: devCol.implicitHeight

                ColumnLayout {
                    id: devCol
                    width: parent.width
                    spacing: 8
                    readonly property var dev: root.selectedDevice || ({})

                    RowLayout {
                        Layout.fillWidth: true
                        spacing: 8

                        Label {
                            text: devCol.dev.label || ""
                            font.pixelSize: 15
                            font.bold: true
                        }

                        Rectangle {
                            Layout.preferredWidth: catLbl.implicitWidth + 12
                            Layout.preferredHeight: 22
                            radius: Math.min(4, theme.radius)
                            color: root.borderColor
                            Label {
                                id: catLbl
                                anchors.centerIn: parent
                                font.pixelSize: 10
                                font.bold: true
                                text: root.categoryBadge(devCol.dev.category || "unknown")
                            }
                        }

                        Rectangle {
                            Layout.preferredWidth: riskLbl.implicitWidth + 12
                            Layout.preferredHeight: 22
                            radius: Math.min(4, theme.radius)
                            color: root.riskColor(devCol.dev.dataRisk || "normal")
                            Label {
                                id: riskLbl
                                anchors.centerIn: parent
                                font.pixelSize: 10
                                font.bold: true
                                color: root.badgeForegroundFn(root.riskColor(devCol.dev.dataRisk || "normal"))
                                text: root.riskLabel(devCol.dev.dataRisk || "normal")
                            }
                        }

                        Label {
                            visible: (devCol.dev.aiConfidence || "") !== ""
                            font.pixelSize: 11
                            color: root.mutedColor
                            text: root.confidenceLabelFn(devCol.dev.aiConfidence || "")
                        }

                        Item { Layout.fillWidth: true }

                        Label {
                            font.pixelSize: 12
                            color: root.mutedColor
                            text: qsTr("Sent %1 · Recv %2")
                                .arg(root.formatBytesFn(devCol.dev.bytesSent || 0))
                                .arg(root.formatBytesFn(devCol.dev.bytesRecv || 0))
                        }
                    }

                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.Wrap
                        font.pixelSize: 12
                        color: (devCol.dev.aiReasoning || "") !== "" ? theme.foreground : root.mutedColor
                        text: (devCol.dev.aiReasoning || "") !== ""
                            ? qsTr("Local AI device guess: %1").arg(devCol.dev.aiReasoning)
                            : qsTr("Press A after recording to let local Ollama guess this device's type and audit its outgoing data.")
                    }

                    GridLayout {
                        Layout.fillWidth: true
                        columns: 2
                        columnSpacing: 16
                        rowSpacing: 4

                        Label { text: qsTr("IP / Hardware"); font.pixelSize: 11; color: root.mutedColor }
                        Label {
                            Layout.fillWidth: true
                            font.pixelSize: 11
                            elide: Text.ElideRight
                            text: {
                                let parts = [devCol.dev.ip || "—"]
                                if (devCol.dev.mac) parts.push(devCol.dev.mac)
                                if (devCol.dev.ouiVendor) parts.push("(" + devCol.dev.ouiVendor + ")")
                                return parts.join(" ")
                            }
                        }

                        Label { text: qsTr("OS / Hostname"); font.pixelSize: 11; color: root.mutedColor }
                        Label {
                            Layout.fillWidth: true
                            font.pixelSize: 11
                            elide: Text.ElideRight
                            text: {
                                let parts = []
                                if (devCol.dev.hostname) parts.push(devCol.dev.hostname)
                                if (devCol.dev.dhcpVendor) parts.push(devCol.dev.dhcpVendor)
                                if (devCol.dev.osHint) parts.push(devCol.dev.osHint)
                                return parts.length > 0 ? parts.join(" · ") : "—"
                            }
                        }

                        Label {
                            visible: (devCol.dev.mdnsServices || []).length > 0 || (devCol.dev.sniHosts || []).length > 0 || (devCol.dev.queriedDomains || []).length > 0
                            text: qsTr("Observed domains"); font.pixelSize: 11; color: root.mutedColor
                        }
                        Label {
                            visible: (devCol.dev.mdnsServices || []).length > 0 || (devCol.dev.sniHosts || []).length > 0 || (devCol.dev.queriedDomains || []).length > 0
                            Layout.fillWidth: true
                            font.pixelSize: 11
                            wrapMode: Text.Wrap
                            text: [].concat(devCol.dev.mdnsServices || [], devCol.dev.sniHosts || [], devCol.dev.queriedDomains || []).slice(0, 8).join(", ")
                        }

                        Label {
                            visible: (devCol.dev.telemetryDomains || []).length > 0
                            text: qsTr("Vendor telemetry"); font.pixelSize: 11; font.bold: true; color: root.mediumColor
                        }
                        Label {
                            visible: (devCol.dev.telemetryDomains || []).length > 0
                            Layout.fillWidth: true
                            font.pixelSize: 11
                            wrapMode: Text.Wrap
                            color: root.mediumColor
                            text: (devCol.dev.telemetryDomains || []).join(", ")
                        }
                    }
                }
            }
        }
    }
}

import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1080
    height: 700
    minimumWidth: 780
    minimumHeight: 520
    visible: true
    title: "Wirewatch"
    color: theme.background

    Material.theme: theme.light ? Material.Light : Material.Dark
    Material.accent: theme.accent
    Material.background: theme.background
    Material.foreground: theme.foreground

    readonly property bool rightToLeft: Qt.application.layoutDirection === Qt.RightToLeft
    readonly property color surfaceColor: theme.colors.lighter_background || (theme.light ? "#f0f0f0" : "#1c1c1e")
    readonly property color borderColor: theme.colors.selection || (theme.light ? "#d4d4d8" : "#2f2f35")
    readonly property color mutedColor: Qt.rgba(theme.foreground.r, theme.foreground.g, theme.foreground.b, theme.light ? 0.65 : 0.70)
    readonly property color highColor: theme.colors.red || "#e5484d"
    readonly property color mediumColor: theme.colors.yellow || "#f5a524"
    readonly property color lowColor: theme.colors.cyan || theme.accent
    readonly property color okColor: theme.colors.green || "#30a46c"

    function badgeForeground(bg) {
        const luma = bg.r * 0.299 + bg.g * 0.587 + bg.b * 0.114
        return luma > 0.58 ? "#111111" : "#ffffff"
    }

    // 0 = Session overview & local AI summary, 1 = Network map, 2 = Selected anomaly detail.
    property int detailTab: 0
    readonly property bool modalOpen: helpPopup.opened || quitDialog.opened

    function formatDuration(sec) {
        const s = Math.max(0, Math.floor(sec))
        const h = Math.floor(s / 3600)
        const m = Math.floor((s % 3600) / 60)
        const rem = s % 60
        const pad = function(n) { return n < 10 ? "0" + n : "" + n }
        return pad(h) + ":" + pad(m) + ":" + pad(rem)
    }

    function formatInteger(n) {
        void translator.language
        return Number(n).toLocaleString(Qt.locale(), "f", 0)
    }

    function formatBytes(bytes) {
        void translator.language
        const loc = Qt.locale()
        if (bytes < 1024)
            return Number(bytes).toLocaleString(loc, "f", 0) + " B"
        if (bytes < 1024 * 1024)
            return (bytes / 1024).toLocaleString(loc, "f", 1) + " KB"
        if (bytes < 1024 * 1024 * 1024)
            return (bytes / (1024 * 1024)).toLocaleString(loc, "f", 2) + " MB"
        return (bytes / (1024 * 1024 * 1024)).toLocaleString(loc, "f", 2) + " GB"
    }

    function formatRate(bps) {
        return formatBytes(bps) + "/s"
    }

    function formatClock(ms) {
        void translator.language
        if (!ms || ms <= 0)
            return "—"
        return new Date(ms).toLocaleTimeString(Qt.locale(), Locale.ShortFormat)
    }

    function durationLabel(key) {
        if (key === "15m") return qsTr("15 min")
        if (key === "30m") return qsTr("30 min")
        if (key === "1h") return qsTr("1 hour")
        if (key === "2h") return qsTr("2 hours")
        if (key === "4h") return qsTr("4 hours")
        return qsTr("Continuous")
    }

    function severityLabel(sev) {
        if (sev === "high") return qsTr("High")
        if (sev === "medium") return qsTr("Medium")
        return qsTr("Low")
    }

    function severityColor(sev) {
        if (sev === "high") return win.highColor
        if (sev === "medium") return win.mediumColor
        return win.lowColor
    }

    function verdictLabel(verdict) {
        if (verdict === "normal" || verdict === "benign") return qsTr("Normal")
        if (verdict === "malicious" || verdict === "high_risk") return qsTr("High risk")
        return qsTr("Suspicious")
    }

    function verdictColor(verdict) {
        if (verdict === "normal" || verdict === "benign") return win.okColor
        if (verdict === "malicious" || verdict === "high_risk") return win.highColor
        return win.mediumColor
    }

    function confidenceLabel(conf) {
        if (conf === "high") return qsTr("High confidence")
        if (conf === "low") return qsTr("Low confidence")
        return qsTr("Medium confidence")
    }

    function anomalyTypeLabel(type) {
        if (type === "port_scan") return qsTr("Port scan")
        if (type === "syn_flood") return qsTr("SYN flood")
        if (type === "arp_spoof") return qsTr("ARP spoofing")
        if (type === "traffic_spike") return qsTr("Traffic spike")
        if (type === "dns_anomaly") return qsTr("DNS anomaly")
        if (type === "host_sweep") return qsTr("Host sweep")
        if (type === "beaconing") return qsTr("Beaconing")
        if (type === "suspicious_port") return qsTr("High-risk port")
        if (type === "rst_storm") return qsTr("Reset storm")
        if (type === "vendor_telemetry") return qsTr("Commercial telemetry")
        if (type === "ai_finding") return qsTr("AI-discovered abnormality")
        return type
    }

    function categoryLabel(cat) {
        if (cat === "privacy") return qsTr("Vendor data")
        return qsTr("Intrusion")
    }

    function errorHeadline(code) {
        if (code === "permission_denied") return qsTr("Packet capture permission was denied")
        if (code === "no_interface") return qsTr("No network interface available")
        if (code === "pkexec_missing") return qsTr("Could not launch privilege prompt (pkexec)")
        if (code === "open_failed") return qsTr("Could not open packet capture file")
        return qsTr("Packet capture failed")
    }

    function noticeText(code, arg) {
        if (code === "copied") return qsTr("Anomaly details copied to clipboard")
        if (code === "exported") return qsTr("Report exported to %1").arg(arg)
        if (code === "export_failed") return qsTr("Export failed: %1").arg(arg)
        if (code === "open_failed") return qsTr("Open failed: %1").arg(arg)
        if (code === "pcap_saved") return qsTr("Capture saved to %1").arg(arg)
        if (code === "save_pcap_failed") return qsTr("Save .pcap failed: %1").arg(arg)
        if (code === "ai_review_done") return qsTr("Local review completed by %1").arg(arg)
        return ""
    }

    function requestQuit() {
        if (backend.scanning)
            quitDialog.open()
        else
            Qt.quit()
    }

    onClosing: function(close) {
        if (backend.scanning) {
            close.accepted = false
            quitDialog.open()
        }
    }

    Shortcut { sequence: "?"; onActivated: helpPopup.opened ? helpPopup.close() : helpPopup.open() }
    Shortcut { sequence: "Q"; enabled: !win.modalOpen; onActivated: win.requestQuit() }
    Shortcut { sequence: "Space"; enabled: !win.modalOpen; onActivated: backend.toggleScan() }
    Shortcut {
        sequence: "A"
        enabled: !win.modalOpen && backend.hasSessionData && backend.ollamaAvailable && backend.selectedModel !== ""
        onActivated: backend.aiBusy ? backend.cancelAiReview() : backend.analyzeWithLocalAi()
    }
    Shortcut { sequence: "F"; enabled: !win.modalOpen; onActivated: backend.cycleSeverityFilter() }
    Shortcut { sequence: "Tab"; enabled: !win.modalOpen; onActivated: win.detailTab = (win.detailTab + 1) % 3 }
    Shortcut { sequence: "M"; enabled: !win.modalOpen; onActivated: win.detailTab = 1 }
    Shortcut {
        sequence: "Up"
        enabled: !win.modalOpen && backend.visibleAnomalies.length > 0
        onActivated: {
            backend.selectAnomaly(Math.max(0, backend.selectedAnomalyIndex - 1))
            win.detailTab = 2
        }
    }
    Shortcut {
        sequence: "Down"
        enabled: !win.modalOpen && backend.visibleAnomalies.length > 0
        onActivated: {
            backend.selectAnomaly(Math.min(backend.visibleAnomalies.length - 1, backend.selectedAnomalyIndex + 1))
            win.detailTab = 2
        }
    }
    Shortcut { sequence: "D"; enabled: !win.modalOpen && backend.selectedAnomalyIndex >= 0; onActivated: backend.dismissSelected() }
    Shortcut { sequence: "C"; enabled: !win.modalOpen && backend.selectedAnomalyIndex >= 0; onActivated: backend.copySelectedAnomaly() }
    Shortcut { sequence: "O"; enabled: !win.modalOpen && !backend.scanning; onActivated: backend.openPcapDialog() }
    Shortcut { sequence: "S"; enabled: !win.modalOpen && !backend.scanning && backend.hasRecordedPcap; onActivated: backend.savePcapDialog() }
    Shortcut { sequence: "E"; enabled: !win.modalOpen && backend.hasSessionData; onActivated: backend.exportReportDialog() }
    Shortcut { sequence: "X"; enabled: !win.modalOpen && !backend.scanning && backend.hasSessionData; onActivated: backend.clearSession() }
    Shortcut { sequence: "R"; enabled: !win.modalOpen; onActivated: { backend.refreshInterfaces(); backend.refreshModels() } }
    Shortcut { sequences: [StandardKey.Undo]; enabled: !win.modalOpen && backend.canUndo; onActivated: backend.undo() }
    Shortcut { sequences: [StandardKey.Redo]; enabled: !win.modalOpen && backend.canRedo; onActivated: backend.redo() }

    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: win.rightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // Top control bar: interface, scan duration, local Ollama model, status, primary action.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 60
                color: win.surfaceColor

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 10

                    ComboBox {
                        id: ifaceBox
                        objectName: "ifaceBox"
                        Layout.preferredWidth: 160
                        enabled: !backend.scanning
                        focusPolicy: Qt.NoFocus
                        Material.roundedScale: theme.radius
                        model: backend.interfaces
                        currentIndex: backend.selectedInterfaceIndex
                        displayText: currentIndex >= 0 && currentIndex < backend.interfaces.length
                            ? backend.interfaces[currentIndex].name
                              + (backend.interfaces[currentIndex].up ? "" : " (" + qsTr("down") + ")")
                            : qsTr("No interface")
                        delegate: ItemDelegate {
                            required property var modelData
                            required property int index
                            width: ifaceBox.width
                            highlighted: ifaceBox.highlightedIndex === index
                            text: modelData.name + " · " + modelData.kind + (modelData.up ? "" : " (" + qsTr("down") + ")")
                        }
                        onActivated: function(idx) { backend.selectInterface(idx) }
                    }

                    ComboBox {
                        id: durationBox
                        objectName: "durationBox"
                        Layout.preferredWidth: 138
                        enabled: !backend.scanning
                        focusPolicy: Qt.NoFocus
                        Material.roundedScale: theme.radius
                        model: backend.durationPresets
                        currentIndex: backend.selectedDurationIndex
                        displayText: currentIndex >= 0 && currentIndex < backend.durationPresets.length
                            ? win.durationLabel(backend.durationPresets[currentIndex].key)
                            : ""
                        delegate: ItemDelegate {
                            required property var modelData
                            required property int index
                            width: durationBox.width
                            highlighted: durationBox.highlightedIndex === index
                            text: win.durationLabel(modelData.key)
                        }
                        onActivated: function(idx) { backend.selectDuration(idx) }
                    }

                    ComboBox {
                        id: modelBox
                        objectName: "modelBox"
                        Layout.preferredWidth: 210
                        enabled: backend.ollamaAvailable && backend.ollamaModels.length > 0 && !backend.aiBusy
                        focusPolicy: Qt.NoFocus
                        Material.roundedScale: theme.radius
                        model: backend.ollamaModels
                        currentIndex: backend.ollamaModels.indexOf(backend.selectedModel)
                        displayText: backend.ollamaAvailable && backend.selectedModel !== ""
                            ? backend.selectedModel
                            : qsTr("Ollama offline")
                        onActivated: function(idx) {
                            if (idx >= 0 && idx < backend.ollamaModels.length)
                                backend.selectModel(backend.ollamaModels[idx])
                        }
                    }

                    Item { Layout.fillWidth: true }

                    // Live status & countdown indicator.
                    RowLayout {
                        spacing: 8

                        Rectangle {
                            Layout.preferredWidth: 8
                            Layout.preferredHeight: 8
                            radius: 4
                            color: backend.state === "scanning" ? win.okColor
                                 : backend.state === "authorizing" ? win.mediumColor
                                 : backend.state === "error" ? win.highColor
                                 : backend.state === "completed" ? theme.accent
                                 : win.mutedColor
                        }

                        Label {
                            objectName: "statusLabel"
                            font.pixelSize: 13
                            color: theme.foreground
                            text: {
                                if (backend.state === "authorizing")
                                    return qsTr("Waiting for authorization…")
                                if (backend.state === "scanning") {
                                    if (backend.plannedDurationSeconds > 0)
                                        return qsTr("Scanning · %1 left").arg(win.formatDuration(backend.remainingSeconds))
                                    return qsTr("Scanning · %1").arg(win.formatDuration(backend.elapsedSeconds))
                                }
                                if (backend.state === "completed")
                                    return qsTr("Recorded · %1").arg(backend.sourceLabel)
                                if (backend.state === "error")
                                    return qsTr("Error")
                                return qsTr("Ready")
                            }
                        }
                    }

                    Button {
                        id: scanButton
                        objectName: "scanButton"
                        highlighted: true
                        focusPolicy: Qt.NoFocus
                        Material.roundedScale: theme.radius
                        text: backend.scanning ? qsTr("Stop scan") : qsTr("Start scan")
                        onClicked: backend.toggleScan()
                        contentItem: Label {
                            text: scanButton.text
                            font: scanButton.font
                            color: theme.accentForeground
                            horizontalAlignment: Text.AlignHCenter
                            verticalAlignment: Text.AlignVCenter
                        }
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: win.borderColor
                }
            }

            // Progress strip for timed scans.
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 3
                color: "transparent"

                Rectangle {
                    anchors.left: parent.left
                    anchors.top: parent.top
                    anchors.bottom: parent.bottom
                    width: parent.width * backend.progress
                    color: theme.accent
                    visible: backend.progress > 0
                }
            }

            // Inline error banner when capture fails or permission is denied.
            Rectangle {
                objectName: "errorBanner"
                Layout.fillWidth: true
                Layout.preferredHeight: errorRow.implicitHeight + 20
                visible: backend.state === "error"
                color: Qt.rgba(win.highColor.r, win.highColor.g, win.highColor.b, 0.14)

                RowLayout {
                    id: errorRow
                    anchors.fill: parent
                    anchors.margins: 10
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    spacing: 12

                    ColumnLayout {
                        Layout.fillWidth: true
                        spacing: 2

                        Label {
                            Layout.fillWidth: true
                            text: win.errorHeadline(backend.errorCode)
                            font.bold: true
                            color: win.highColor
                            wrapMode: Text.Wrap
                        }
                        Label {
                            Layout.fillWidth: true
                            visible: backend.errorDetail !== "" || backend.errorCode === "permission_denied"
                            font.pixelSize: 12
                            color: theme.foreground
                            wrapMode: Text.Wrap
                            text: backend.errorCode === "permission_denied"
                                ? (backend.errorDetail !== "" ? backend.errorDetail + " — " : "")
                                  + qsTr("Approve the prompt to capture packets, or grant cap_net_raw to the wirewatch binary.")
                                : backend.errorDetail
                        }
                    }

                    Button {
                        text: qsTr("Retry")
                        focusPolicy: Qt.NoFocus
                        Material.roundedScale: theme.radius
                        onClicked: backend.startScan()
                    }
                }

                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: win.highColor
                    opacity: 0.4
                }
            }

            // Brief status notice bar (clipboard copy, report exported, AI finished).
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 32
                visible: backend.statusNoticeCode !== ""
                color: Qt.rgba(theme.accent.r, theme.accent.g, theme.accent.b, 0.15)

                Label {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 16
                    verticalAlignment: Text.AlignVCenter
                    font.pixelSize: 12
                    color: theme.foreground
                    elide: Text.ElideRight
                    text: win.noticeText(backend.statusNoticeCode, backend.statusNoticeArg)
                }
            }

            // Main two-pane workspace: Anomaly list on the left, Overview / Detail on the right.
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // Left pane: Abnormalities feed and severity filters.
                Rectangle {
                    Layout.preferredWidth: 340
                    Layout.fillHeight: true
                    color: win.surfaceColor

                    ColumnLayout {
                        anchors.fill: parent
                        spacing: 0

                        // Pane header + severity filter pills.
                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.margins: 12
                            spacing: 8

                            RowLayout {
                                Layout.fillWidth: true

                                Label {
                                    Layout.fillWidth: true
                                    text: qsTr("Abnormalities")
                                    font.pixelSize: 14
                                    font.bold: true
                                }
                                Label {
                                    objectName: "anomalyCount"
                                    text: qsTr("%Ln active", "", backend.activeAnomalyCount)
                                    font.pixelSize: 12
                                    color: win.mutedColor
                                }
                            }

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6

                                Repeater {
                                    model: [
                                        { key: "all", label: qsTr("All"), count: backend.activeAnomalyCount },
                                        { key: "high", label: qsTr("High"), count: backend.highCount },
                                        { key: "medium", label: qsTr("Medium"), count: backend.mediumCount },
                                        { key: "low", label: qsTr("Low"), count: backend.lowCount }
                                    ]
                                    delegate: Rectangle {
                                        required property var modelData
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: 28
                                        radius: Math.min(4, theme.radius)
                                        color: backend.severityFilter === modelData.key
                                            ? theme.accent : "transparent"
                                        border.color: backend.severityFilter === modelData.key
                                            ? theme.accent : win.borderColor

                                        Label {
                                            anchors.centerIn: parent
                                            font.pixelSize: 11
                                            font.bold: backend.severityFilter === modelData.key
                                            color: backend.severityFilter === modelData.key
                                                ? theme.accentForeground : theme.foreground
                                            text: modelData.label + " (" + modelData.count + ")"
                                        }
                                        MouseArea {
                                            anchors.fill: parent
                                            onClicked: backend.setSeverityFilter(modelData.key)
                                        }
                                    }
                                }
                            }
                        }

                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: win.borderColor
                        }

                        Item {
                            Layout.fillWidth: true
                            Layout.fillHeight: true

                            ListView {
                                id: anomalyList
                                objectName: "anomalyList"
                                anchors.fill: parent
                                anchors.margins: 8
                                clip: true
                                spacing: 4
                                model: backend.visibleAnomalies
                                currentIndex: backend.selectedAnomalyIndex

                                delegate: Rectangle {
                                    required property int index
                                    required property var modelData
                                    width: ListView.view.width
                                    height: 70
                                    radius: Math.min(4, theme.radius)
                                    color: index === backend.selectedAnomalyIndex
                                        ? win.borderColor : "transparent"

                                    RowLayout {
                                        anchors.fill: parent
                                        anchors.margins: 10
                                        spacing: 10

                                        Rectangle {
                                            Layout.preferredWidth: 4
                                            Layout.fillHeight: true
                                            radius: 2
                                            color: win.severityColor(modelData.severity)
                                        }

                                        ColumnLayout {
                                            Layout.fillWidth: true
                                            spacing: 3

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                Label {
                                                    Layout.fillWidth: true
                                                    text: (modelData.aiDetected || modelData.type === "vendor_telemetry") && modelData.title !== ""
                                                        ? modelData.title
                                                        : win.anomalyTypeLabel(modelData.type)
                                                    font.bold: true
                                                    font.pixelSize: 13
                                                    elide: Text.ElideRight
                                                }

                                                Label {
                                                    visible: modelData.hitCount > 1
                                                    text: "×" + modelData.hitCount
                                                    font.pixelSize: 11
                                                    color: win.mutedColor
                                                }
                                            }

                                            Label {
                                                Layout.fillWidth: true
                                                text: {
                                                    const portSuffix = modelData.dstPort > 0 ? ":" + modelData.dstPort : ""
                                                    if (modelData.srcIp !== "" && modelData.dstIp !== "")
                                                        return modelData.srcIp + " → " + modelData.dstIp + portSuffix
                                                    return modelData.srcIp !== "" ? modelData.srcIp : modelData.protocol
                                                }
                                                font.pixelSize: 12
                                                color: win.mutedColor
                                                elide: Text.ElideRight
                                            }

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 6

                                                Label {
                                                    font.pixelSize: 11
                                                    color: win.severityColor(modelData.severity)
                                                    text: win.severityLabel(modelData.severity)
                                                }

                                                Label {
                                                    visible: modelData.category === "privacy"
                                                    font.pixelSize: 11
                                                    color: win.mediumColor
                                                    text: "· " + qsTr("Vendor data")
                                                }

                                                Label {
                                                    visible: modelData.aiDetected
                                                    font.pixelSize: 11
                                                    font.bold: true
                                                    color: theme.accent
                                                    text: "· " + qsTr("AI detected")
                                                }

                                                Label {
                                                    visible: !modelData.aiDetected && modelData.aiVerdict !== ""
                                                    font.pixelSize: 11
                                                    font.bold: true
                                                    color: win.verdictColor(modelData.aiVerdict)
                                                    text: "· " + qsTr("AI: %1").arg(win.verdictLabel(modelData.aiVerdict))
                                                }

                                                Item { Layout.fillWidth: true }

                                                Label {
                                                    font.pixelSize: 11
                                                    color: win.mutedColor
                                                    text: win.formatClock(modelData.lastSeenMs)
                                                }
                                            }
                                        }
                                    }

                                    MouseArea {
                                        anchors.fill: parent
                                        onClicked: {
                                            backend.selectAnomaly(index)
                                            win.detailTab = 2
                                        }
                                    }
                                }
                            }

                            // Empty state message so the pane is never blank.
                            ColumnLayout {
                                anchors.centerIn: parent
                                width: parent.width - 40
                                spacing: 8
                                visible: backend.visibleAnomalies.length === 0

                                Label {
                                    Layout.fillWidth: true
                                    horizontalAlignment: Text.AlignHCenter
                                    wrapMode: Text.Wrap
                                    font.pixelSize: 14
                                    color: theme.foreground
                                    text: {
                                        if (backend.scanning)
                                            return qsTr("Listening on %1 — no abnormalities yet").arg(backend.selectedInterfaceName)
                                        if (backend.hasSessionData && backend.activeAnomalyCount === 0)
                                            return qsTr("No abnormalities detected")
                                        if (backend.hasSessionData && backend.severityFilter !== "all")
                                            return qsTr("No matching abnormalities in this filter")
                                        const preset = backend.durationPresets[backend.selectedDurationIndex]
                                        return qsTr("Press Space to start a %1 scan").arg(win.durationLabel(preset.key))
                                    }
                                }

                                Label {
                                    Layout.fillWidth: true
                                    horizontalAlignment: Text.AlignHCenter
                                    wrapMode: Text.Wrap
                                    font.pixelSize: 12
                                    color: win.mutedColor
                                    text: backend.scanning
                                        ? qsTr("%Ln packets inspected", "", backend.totalPackets)
                                        : qsTr("Or press O to inspect an existing .pcap file")
                                }
                            }
                        }
                    }

                    Rectangle {
                        anchors.top: parent.top
                        anchors.bottom: parent.bottom
                        anchors.right: parent.right
                        width: 1
                        color: win.borderColor
                    }
                }

                // Right pane: Overview + Local AI Summary OR Selected Anomaly Detail.
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: 0

                    // Sub-header bar with mode tabs & file actions.
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 46
                        color: theme.background

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 6

                            Repeater {
                                model: [
                                    { idx: 0, label: qsTr("Session overview") },
                                    { idx: 1, label: qsTr("Network map") },
                                    { idx: 2, label: qsTr("Selected anomaly") }
                                ]
                                delegate: Rectangle {
                                    required property var modelData
                                    Layout.preferredWidth: tabLabel.implicitWidth + 18
                                    Layout.preferredHeight: 30
                                    radius: Math.min(4, theme.radius)
                                    color: win.detailTab === modelData.idx ? win.surfaceColor : "transparent"
                                    border.color: win.detailTab === modelData.idx ? win.borderColor : "transparent"

                                    Label {
                                        id: tabLabel
                                        anchors.centerIn: parent
                                        text: modelData.label
                                        font.pixelSize: 12
                                        font.bold: win.detailTab === modelData.idx
                                        color: win.detailTab === modelData.idx ? theme.foreground : win.mutedColor
                                    }
                                    MouseArea {
                                        anchors.fill: parent
                                        onClicked: win.detailTab = modelData.idx
                                    }
                                }
                            }

                            Item { Layout.fillWidth: true }

                            Button {
                                flat: true
                                leftPadding: 8
                                rightPadding: 8
                                focusPolicy: Qt.NoFocus
                                Material.roundedScale: theme.radius
                                enabled: !backend.scanning
                                text: qsTr("Open .pcap")
                                onClicked: backend.openPcapDialog()
                            }

                            Button {
                                objectName: "savePcapButton"
                                flat: true
                                leftPadding: 8
                                rightPadding: 8
                                focusPolicy: Qt.NoFocus
                                Material.roundedScale: theme.radius
                                enabled: !backend.scanning && backend.hasRecordedPcap
                                text: qsTr("Save .pcap")
                                onClicked: backend.savePcapDialog()
                            }

                            Button {
                                flat: true
                                leftPadding: 8
                                rightPadding: 8
                                focusPolicy: Qt.NoFocus
                                Material.roundedScale: theme.radius
                                enabled: backend.hasSessionData
                                text: qsTr("Export")
                                onClicked: backend.exportReportDialog()
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.borderColor
                        }
                    }

                    StackLayout {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        currentIndex: win.detailTab

                        // Page 0: Session overview & local Ollama post-scan review.
                        Item {
                            Flickable {
                                anchors.fill: parent
                                anchors.margins: 20
                                clip: true
                                contentWidth: width
                                contentHeight: overviewCol.implicitHeight

                                ColumnLayout {
                                    id: overviewCol
                                    width: parent.width
                                    spacing: 16

                                    // 4 KPI summary cards.
                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 12

                                        Repeater {
                                            model: [
                                                {
                                                    title: qsTr("Packets"),
                                                    value: win.formatInteger(backend.totalPackets),
                                                    sub: qsTr("%1 pkt/s").arg(Math.round(backend.currentPacketsPerSec))
                                                },
                                                {
                                                    title: qsTr("Volume"),
                                                    value: win.formatBytes(backend.totalBytes),
                                                    sub: win.formatRate(backend.currentBytesPerSec)
                                                },
                                                {
                                                    title: qsTr("Peak rate"),
                                                    value: win.formatRate(backend.peakBytesPerSec),
                                                    sub: qsTr("Baseline %1").arg(win.formatRate(backend.baselineBytesPerSec))
                                                },
                                                {
                                                    title: qsTr("Flagged"),
                                                    value: String(backend.activeAnomalyCount),
                                                    sub: qsTr("%1 high · %2 med").arg(backend.highCount).arg(backend.mediumCount)
                                                }
                                            ]
                                            delegate: Rectangle {
                                                required property var modelData
                                                Layout.fillWidth: true
                                                Layout.preferredHeight: 82
                                                radius: theme.radius
                                                color: win.surfaceColor
                                                border.color: win.borderColor

                                                ColumnLayout {
                                                    anchors.fill: parent
                                                    anchors.margins: 12
                                                    spacing: 2

                                                    Label {
                                                        text: modelData.title
                                                        font.pixelSize: 11
                                                        color: win.mutedColor
                                                    }
                                                    Label {
                                                        Layout.fillWidth: true
                                                        text: modelData.value
                                                        font.pixelSize: 20
                                                        font.bold: true
                                                        elide: Text.ElideRight
                                                    }
                                                    Label {
                                                        Layout.fillWidth: true
                                                        text: modelData.sub
                                                        font.pixelSize: 11
                                                        color: win.mutedColor
                                                        elide: Text.ElideRight
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    // Local Ollama Post-Scan Review Card.
                                    Rectangle {
                                        objectName: "aiCard"
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: aiCardCol.implicitHeight + 32
                                        radius: theme.radius
                                        color: win.surfaceColor
                                        border.color: backend.aiVerdict !== ""
                                            ? win.verdictColor(backend.aiVerdict) : win.borderColor

                                        ColumnLayout {
                                            id: aiCardCol
                                            anchors.fill: parent
                                            anchors.margins: 16
                                            spacing: 10

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 10

                                                Label {
                                                    text: qsTr("Local AI review")
                                                    font.pixelSize: 15
                                                    font.bold: true
                                                }

                                                Label {
                                                    font.pixelSize: 11
                                                    color: win.okColor
                                                    text: qsTr("Local only · 127.0.0.1")
                                                }

                                                Rectangle {
                                                    visible: backend.aiVerdict !== ""
                                                    Layout.preferredWidth: verdictLbl.implicitWidth + 16
                                                    Layout.preferredHeight: 24
                                                    radius: Math.min(4, theme.radius)
                                                    color: win.verdictColor(backend.aiVerdict)

                                                    Label {
                                                        id: verdictLbl
                                                        anchors.centerIn: parent
                                                        font.pixelSize: 11
                                                        font.bold: true
                                                        color: win.badgeForeground(win.verdictColor(backend.aiVerdict))
                                                        text: win.verdictLabel(backend.aiVerdict)
                                                    }
                                                }

                                                Label {
                                                    visible: backend.aiConfidence !== ""
                                                    font.pixelSize: 12
                                                    color: win.mutedColor
                                                    text: win.confidenceLabel(backend.aiConfidence)
                                                }

                                                Item { Layout.fillWidth: true }

                                                CheckBox {
                                                    id: autoAiCheck
                                                    focusPolicy: Qt.NoFocus
                                                    checked: backend.autoReviewAfterScan
                                                    text: qsTr("Review after scan")
                                                    onToggled: backend.setAutoReviewAfterScan(checked)
                                                }

                                                Button {
                                                    objectName: "analyzeButton"
                                                    focusPolicy: Qt.NoFocus
                                                    Material.roundedScale: theme.radius
                                                    enabled: backend.aiBusy
                                                        || (backend.hasSessionData && backend.ollamaAvailable && backend.selectedModel !== "")
                                                    text: backend.aiBusy ? qsTr("Cancel") : qsTr("Analyze now")
                                                    onClicked: backend.aiBusy ? backend.cancelAiReview() : backend.analyzeWithLocalAi()
                                                }
                                            }

                                            // Busy state.
                                            RowLayout {
                                                Layout.fillWidth: true
                                                visible: backend.aiBusy
                                                spacing: 10

                                                BusyIndicator {
                                                    Layout.preferredWidth: 22
                                                    Layout.preferredHeight: 22
                                                    running: backend.aiBusy
                                                }
                                                Label {
                                                    Layout.fillWidth: true
                                                    wrapMode: Text.Wrap
                                                    text: backend.aiTokensGenerated > 0
                                                        ? qsTr("Reviewing locally with %1… (%2 tokens)").arg(backend.selectedModel).arg(win.formatInteger(backend.aiTokensGenerated))
                                                        : qsTr("Reviewing recorded traffic digest locally with %1…").arg(backend.selectedModel)
                                                }
                                            }

                                            // Error state.
                                            Label {
                                                Layout.fillWidth: true
                                                visible: !backend.aiBusy && backend.aiError !== ""
                                                wrapMode: Text.Wrap
                                                color: win.highColor
                                                text: backend.ollamaAvailable
                                                    ? qsTr("Local AI review failed: %1").arg(backend.aiError)
                                                    : qsTr("Local Ollama server not reachable at 127.0.0.1:11434. Start Ollama to enable post-scan AI judgement.")
                                            }

                                            // Completed AI review summary.
                                            Label {
                                                objectName: "aiSummaryLabel"
                                                Layout.fillWidth: true
                                                visible: !backend.aiBusy && backend.aiSummary !== ""
                                                wrapMode: Text.Wrap
                                                text: backend.aiSummary
                                            }

                                            Label {
                                                Layout.fillWidth: true
                                                visible: !backend.aiBusy && backend.aiModelUsed !== ""
                                                font.pixelSize: 11
                                                color: win.mutedColor
                                                text: qsTr("Evaluated locally by %1 — no traffic sent off this machine.").arg(backend.aiModelUsed)
                                            }

                                            // Additional AI findings beyond deterministic rules.
                                            ColumnLayout {
                                                Layout.fillWidth: true
                                                visible: !backend.aiBusy && backend.aiAdditionalFindings.length > 0
                                                spacing: 6

                                                Label {
                                                    text: qsTr("Additional AI observations")
                                                    font.pixelSize: 12
                                                    font.bold: true
                                                    color: win.mutedColor
                                                }

                                                Repeater {
                                                    model: backend.aiAdditionalFindings
                                                    delegate: RowLayout {
                                                        required property var modelData
                                                        Layout.fillWidth: true
                                                        spacing: 8

                                                        Rectangle {
                                                            Layout.preferredWidth: 8
                                                            Layout.preferredHeight: 8
                                                            Layout.alignment: Qt.AlignTop
                                                            Layout.topMargin: 5
                                                            radius: 4
                                                            color: win.severityColor(modelData.severity)
                                                        }

                                                        Label {
                                                            Layout.fillWidth: true
                                                            wrapMode: Text.Wrap
                                                            font.pixelSize: 12
                                                            text: modelData.title + " — " + modelData.reason
                                                        }
                                                    }
                                                }
                                            }

                                            // Telemetry summary showing what the local LLM will inspect.
                                            Label {
                                                Layout.fillWidth: true
                                                visible: backend.hasSessionData
                                                font.pixelSize: 12
                                                color: win.mutedColor
                                                wrapMode: Text.Wrap
                                                text: qsTr("Telemetry captured for local AI: %1 devices · %2 flows · %3 domains · %4 windows")
                                                    .arg(win.formatInteger(backend.discoveredDeviceCount))
                                                    .arg(win.formatInteger(backend.trackedFlowCount))
                                                    .arg(win.formatInteger(backend.uniqueDomainCount))
                                                    .arg(win.formatInteger(backend.timelineBucketCount))
                                            }

                                            // Idle explanation before first review.
                                            Label {
                                                Layout.fillWidth: true
                                                visible: !backend.aiBusy && backend.aiSummary === "" && backend.aiError === ""
                                                wrapMode: Text.Wrap
                                                font.pixelSize: 13
                                                color: win.mutedColor
                                                text: backend.selectedModel !== ""
                                                    ? qsTr("Records directional flows, rare DNS domains, and timeline windows with zero LLM load, then lets %1 discover abnormalities locally on 127.0.0.1.").arg(backend.selectedModel)
                                                    : qsTr("Deterministic packet detectors run locally in real time. Select a local Ollama model to add post-scan AI judgement.")
                                            }
                                        }
                                    }

                                    // Protocol breakdown + Top talkers side-by-side.
                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 12

                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.preferredWidth: 1
                                            Layout.preferredHeight: Math.max(180, protoCol.implicitHeight + 28)
                                            Layout.alignment: Qt.AlignTop
                                            radius: theme.radius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                id: protoCol
                                                anchors.fill: parent
                                                anchors.margins: 14
                                                spacing: 8

                                                Label {
                                                    text: qsTr("Protocols")
                                                    font.pixelSize: 13
                                                    font.bold: true
                                                }

                                                Label {
                                                    visible: backend.protocolBreakdown.length === 0
                                                    text: qsTr("No packets recorded yet")
                                                    font.pixelSize: 12
                                                    color: win.mutedColor
                                                }

                                                Repeater {
                                                    model: backend.protocolBreakdown
                                                    delegate: ColumnLayout {
                                                        required property var modelData
                                                        Layout.fillWidth: true
                                                        spacing: 3

                                                        RowLayout {
                                                            Layout.fillWidth: true
                                                            Label {
                                                                Layout.fillWidth: true
                                                                font.pixelSize: 12
                                                                text: modelData.name
                                                            }
                                                            Label {
                                                                font.pixelSize: 12
                                                                color: win.mutedColor
                                                                text: win.formatInteger(modelData.packets)
                                                                    + " (" + win.formatInteger(Math.round(modelData.share * 100)) + "%)"
                                                            }
                                                        }

                                                        Rectangle {
                                                            Layout.fillWidth: true
                                                            Layout.preferredHeight: 6
                                                            radius: Math.min(3, theme.radius)
                                                            color: win.borderColor

                                                            Rectangle {
                                                                anchors.left: parent.left
                                                                anchors.top: parent.top
                                                                anchors.bottom: parent.bottom
                                                                width: Math.max(4, parent.width * modelData.share)
                                                                radius: Math.min(3, theme.radius)
                                                                color: theme.accent
                                                            }
                                                        }
                                                    }
                                                }

                                                Item { Layout.fillHeight: true }
                                            }
                                        }

                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.preferredWidth: 1
                                            Layout.preferredHeight: Math.max(180, talkerCol.implicitHeight + 28)
                                            Layout.alignment: Qt.AlignTop
                                            radius: theme.radius
                                            color: win.surfaceColor
                                            border.color: win.borderColor

                                            ColumnLayout {
                                                id: talkerCol
                                                anchors.fill: parent
                                                anchors.margins: 14
                                                spacing: 6

                                                Label {
                                                    text: qsTr("Top hosts")
                                                    font.pixelSize: 13
                                                    font.bold: true
                                                }

                                                Label {
                                                    visible: backend.topTalkers.length === 0
                                                    text: qsTr("No hosts observed yet")
                                                    font.pixelSize: 12
                                                    color: win.mutedColor
                                                }

                                                Repeater {
                                                    model: backend.topTalkers
                                                    delegate: RowLayout {
                                                        required property var modelData
                                                        Layout.fillWidth: true
                                                        spacing: 8

                                                        Label {
                                                            Layout.fillWidth: true
                                                            font.pixelSize: 12
                                                            elide: Text.ElideRight
                                                            text: modelData.ip
                                                        }
                                                        Label {
                                                            font.pixelSize: 11
                                                            color: win.mutedColor
                                                            text: modelData.protocols
                                                        }
                                                        Label {
                                                            font.pixelSize: 12
                                                            font.bold: true
                                                            text: win.formatBytes(modelData.bytes)
                                                        }
                                                    }
                                                }

                                                Item { Layout.fillHeight: true }
                                            }
                                        }
                                    }

                                    // Top DNS queries card when DNS queries have been observed.
                                    Rectangle {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: dnsCol.implicitHeight + 28
                                        visible: backend.topDnsQueries.length > 0
                                        radius: theme.radius
                                        color: win.surfaceColor
                                        border.color: win.borderColor

                                        ColumnLayout {
                                            id: dnsCol
                                            anchors.fill: parent
                                            anchors.margins: 14
                                            spacing: 6

                                            Label {
                                                text: qsTr("Top DNS queries")
                                                font.pixelSize: 13
                                                font.bold: true
                                            }

                                            Repeater {
                                                model: backend.topDnsQueries
                                                delegate: RowLayout {
                                                    required property var modelData
                                                    Layout.fillWidth: true
                                                    spacing: 8

                                                    Label {
                                                        Layout.fillWidth: true
                                                        font.pixelSize: 12
                                                        elide: Text.ElideRight
                                                        text: modelData.domain
                                                    }
                                                    Label {
                                                        font.pixelSize: 12
                                                        color: win.mutedColor
                                                        text: qsTr("%Ln queries", "", modelData.count)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Page 1: Interactive LAN Network Map & AI device type guesses.
                        NetworkMap {
                            objectName: "networkMap"
                            nodes: backend.networkNodes
                            edges: backend.networkEdges
                            selectedDevice: backend.selectedDevice
                            surfaceColor: win.surfaceColor
                            borderColor: win.borderColor
                            mutedColor: win.mutedColor
                            highColor: win.highColor
                            mediumColor: win.mediumColor
                            okColor: win.okColor
                            rightToLeft: win.rightToLeft
                            formatBytesFn: win.formatBytes
                            badgeForegroundFn: win.badgeForeground
                            confidenceLabelFn: win.confidenceLabel
                            onDeviceClicked: function(ip) { backend.selectDevice(ip) }
                        }

                        // Page 2: Selected anomaly detail inspector.
                        Item {
                            Label {
                                anchors.centerIn: parent
                                visible: backend.selectedAnomalyIndex < 0
                                color: win.mutedColor
                                text: qsTr("Select an abnormality from the list to inspect it")
                            }

                            Flickable {
                                anchors.fill: parent
                                anchors.margins: 20
                                visible: backend.selectedAnomalyIndex >= 0
                                clip: true
                                contentWidth: width
                                contentHeight: detailCol.implicitHeight

                                ColumnLayout {
                                    id: detailCol
                                    width: parent.width
                                    spacing: 16
                                    readonly property var rec: backend.selectedAnomaly

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 10

                                        Rectangle {
                                            Layout.preferredWidth: sevBadge.implicitWidth + 16
                                            Layout.preferredHeight: 24
                                            radius: Math.min(4, theme.radius)
                                            color: win.severityColor(detailCol.rec.severity || "low")

                                            Label {
                                                id: sevBadge
                                                anchors.centerIn: parent
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: win.badgeForeground(win.severityColor(detailCol.rec.severity || "low"))
                                                text: win.severityLabel(detailCol.rec.severity || "low")
                                            }
                                        }

                                        Rectangle {
                                            Layout.preferredWidth: catBadgeLbl.implicitWidth + 14
                                            Layout.preferredHeight: 24
                                            radius: Math.min(4, theme.radius)
                                            color: detailCol.rec.category === "privacy" ? win.mediumColor : win.borderColor

                                            Label {
                                                id: catBadgeLbl
                                                anchors.centerIn: parent
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: detailCol.rec.category === "privacy"
                                                    ? win.badgeForeground(win.mediumColor) : theme.foreground
                                                text: win.categoryLabel(detailCol.rec.category || "intrusion")
                                            }
                                        }

                                        Rectangle {
                                            visible: detailCol.rec.aiDetected === true
                                            Layout.preferredWidth: aiBadgeLbl.implicitWidth + 14
                                            Layout.preferredHeight: 24
                                            radius: Math.min(4, theme.radius)
                                            color: theme.accent

                                            Label {
                                                id: aiBadgeLbl
                                                anchors.centerIn: parent
                                                font.pixelSize: 11
                                                font.bold: true
                                                color: theme.accentForeground
                                                text: qsTr("AI detected")
                                            }
                                        }

                                        Label {
                                            font.pixelSize: 12
                                            color: win.mutedColor
                                            text: detailCol.rec.id || ""
                                        }

                                        Item { Layout.fillWidth: true }

                                        Button {
                                            flat: true
                                            focusPolicy: Qt.NoFocus
                                            Material.roundedScale: theme.radius
                                            text: qsTr("Copy")
                                            onClicked: backend.copySelectedAnomaly()
                                        }

                                        Button {
                                            flat: true
                                            focusPolicy: Qt.NoFocus
                                            Material.roundedScale: theme.radius
                                            text: qsTr("Dismiss")
                                            onClicked: backend.dismissSelected()
                                        }
                                    }

                                    Label {
                                        objectName: "detailTitle"
                                        Layout.fillWidth: true
                                        font.pixelSize: 22
                                        font.bold: true
                                        wrapMode: Text.Wrap
                                        text: (detailCol.rec.aiDetected || detailCol.rec.type === "vendor_telemetry") && (detailCol.rec.title || "") !== ""
                                            ? detailCol.rec.title
                                            : win.anomalyTypeLabel(detailCol.rec.type || "")
                                    }

                                    Label {
                                        Layout.fillWidth: true
                                        wrapMode: Text.Wrap
                                        font.pixelSize: 14
                                        color: theme.foreground
                                        text: detailCol.rec.detail || ""
                                    }

                                    // Metadata grid.
                                    Rectangle {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: metaGrid.implicitHeight + 24
                                        radius: theme.radius
                                        color: win.surfaceColor
                                        border.color: win.borderColor

                                        GridLayout {
                                            id: metaGrid
                                            anchors.fill: parent
                                            anchors.margins: 12
                                            columns: 2
                                            columnSpacing: 20
                                            rowSpacing: 8

                                            Label { text: qsTr("Source"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label { Layout.fillWidth: true; text: detailCol.rec.srcIp || "—"; font.pixelSize: 12; elide: Text.ElideRight }

                                            Label { text: qsTr("Destination"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label {
                                                Layout.fillWidth: true
                                                font.pixelSize: 12
                                                elide: Text.ElideRight
                                                text: {
                                                    const ip = detailCol.rec.dstIp || ""
                                                    const port = detailCol.rec.dstPort || 0
                                                    if (ip === "" && port === 0) return "—"
                                                    return port > 0 ? ip + ":" + port : ip
                                                }
                                            }

                                            Label { text: qsTr("Protocol"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label { Layout.fillWidth: true; text: detailCol.rec.protocol || "—"; font.pixelSize: 12 }

                                            Label { text: qsTr("Occurrences"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label { Layout.fillWidth: true; text: String(detailCol.rec.hitCount || 0); font.pixelSize: 12 }

                                            Label { text: qsTr("First seen"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label { Layout.fillWidth: true; text: win.formatClock(detailCol.rec.firstSeenMs); font.pixelSize: 12 }

                                            Label { text: qsTr("Last seen"); color: win.mutedColor; font.pixelSize: 12 }
                                            Label { Layout.fillWidth: true; text: win.formatClock(detailCol.rec.lastSeenMs); font.pixelSize: 12 }
                                        }
                                    }

                                    // Local AI assessment for this specific anomaly.
                                    Rectangle {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: itemAiCol.implicitHeight + 28
                                        radius: theme.radius
                                        color: win.surfaceColor
                                        border.color: (detailCol.rec.aiVerdict || "") !== ""
                                            ? win.verdictColor(detailCol.rec.aiVerdict) : win.borderColor

                                        ColumnLayout {
                                            id: itemAiCol
                                            anchors.fill: parent
                                            anchors.margins: 14
                                            spacing: 6

                                            RowLayout {
                                                Layout.fillWidth: true
                                                spacing: 8

                                                Label {
                                                    text: qsTr("Local AI judgement")
                                                    font.pixelSize: 13
                                                    font.bold: true
                                                }

                                                Label {
                                                    visible: (detailCol.rec.aiVerdict || "") !== ""
                                                    font.pixelSize: 12
                                                    font.bold: true
                                                    color: win.verdictColor(detailCol.rec.aiVerdict || "")
                                                    text: win.verdictLabel(detailCol.rec.aiVerdict || "")
                                                }
                                            }

                                            Label {
                                                Layout.fillWidth: true
                                                wrapMode: Text.Wrap
                                                font.pixelSize: 13
                                                color: (detailCol.rec.aiReason || "") !== "" ? theme.foreground : win.mutedColor
                                                text: (detailCol.rec.aiReason || "") !== ""
                                                    ? detailCol.rec.aiReason
                                                    : qsTr("Not yet reviewed by local Ollama. Press A after recording to run local AI judgement.")
                                            }

                                            Label {
                                                Layout.fillWidth: true
                                                visible: (detailCol.rec.aiRecommendation || "") !== ""
                                                wrapMode: Text.Wrap
                                                font.pixelSize: 12
                                                color: theme.accent
                                                text: qsTr("Next step: %1").arg(detailCol.rec.aiRecommendation || "")
                                            }
                                        }
                                    }

                                    // Triggering evidence lines.
                                    Rectangle {
                                        Layout.fillWidth: true
                                        Layout.preferredHeight: evCol.implicitHeight + 28
                                        visible: (detailCol.rec.evidence || []).length > 0
                                        radius: theme.radius
                                        color: win.surfaceColor
                                        border.color: win.borderColor

                                        ColumnLayout {
                                            id: evCol
                                            anchors.fill: parent
                                            anchors.margins: 14
                                            spacing: 6

                                            Label {
                                                text: qsTr("Observed evidence")
                                                font.pixelSize: 13
                                                font.bold: true
                                            }

                                            Repeater {
                                                model: detailCol.rec.evidence || []
                                                delegate: Label {
                                                    required property string modelData
                                                    Layout.fillWidth: true
                                                    wrapMode: Text.WrapAnywhere
                                                    font.family: "monospace"
                                                    font.pixelSize: 12
                                                    color: win.mutedColor
                                                    text: modelData
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Keyboard shortcuts overlay.
    Popup {
        id: helpPopup
        objectName: "help"
        anchors.centerIn: Overlay.overlay
        modal: true
        focus: true
        padding: 24
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        ColumnLayout {
            spacing: 10
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                text: qsTr("Keyboard shortcuts")
                font.pixelSize: 16
                font.bold: true
            }

            Repeater {
                model: [
                    { keys: "Space", action: qsTr("Start or stop scan") },
                    { keys: "A", action: qsTr("Analyze recorded traffic with local Ollama") },
                    { keys: "Up / Down", action: qsTr("Select abnormality") },
                    { keys: "Tab", action: qsTr("Cycle overview, map, and detail") },
                    { keys: "M", action: qsTr("Open network map") },
                    { keys: "F", action: qsTr("Cycle severity filter") },
                    { keys: "D", action: qsTr("Dismiss selected abnormality") },
                    { keys: "Ctrl+Z", action: qsTr("Undo dismiss") },
                    { keys: "Ctrl+Shift+Z", action: qsTr("Redo dismiss") },
                    { keys: "C", action: qsTr("Copy selected abnormality") },
                    { keys: "O", action: qsTr("Open .pcap capture file") },
                    { keys: "S", action: qsTr("Save recorded .pcap capture") },
                    { keys: "E", action: qsTr("Export JSON report") },
                    { keys: "X", action: qsTr("Clear session") },
                    { keys: "R", action: qsTr("Refresh interfaces and local models") },
                    { keys: "?", action: qsTr("Show or hide the shortcuts") },
                    { keys: "Q", action: qsTr("Quit") }
                ]
                delegate: RowLayout {
                    required property var modelData
                    spacing: 24

                    Label {
                        Layout.preferredWidth: 110
                        text: modelData.keys
                        color: theme.accent
                        font.bold: true
                        font.pixelSize: 12
                    }
                    Label {
                        text: modelData.action
                        font.pixelSize: 12
                    }
                }
            }
        }
    }

    // Confirm before quitting while a live capture is in progress.
    Dialog {
        id: quitDialog
        objectName: "quitDialog"
        anchors.centerIn: Overlay.overlay
        modal: true
        title: qsTr("Stop active scan?")
        Material.roundedScale: theme.radius
        background: Rectangle {
            color: theme.background
            border.color: win.borderColor
            radius: theme.radius
        }

        contentItem: Item {
            implicitWidth: 340
            implicitHeight: quitMsg.implicitHeight
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Label {
                id: quitMsg
                anchors.left: parent.left
                anchors.right: parent.right
                wrapMode: Text.Wrap
                text: qsTr("A network scan is currently running on %1. Stopping it now will end recording early.").arg(backend.selectedInterfaceName)
            }
        }

        footer: DialogButtonBox {
            LayoutMirroring.enabled: win.rightToLeft
            LayoutMirroring.childrenInherit: true

            Button {
                text: qsTr("Keep scanning")
                DialogButtonBox.buttonRole: DialogButtonBox.RejectRole
                Material.roundedScale: theme.radius
            }
            Button {
                text: qsTr("Stop and quit")
                DialogButtonBox.buttonRole: DialogButtonBox.AcceptRole
                Material.roundedScale: theme.radius
            }
        }

        onAccepted: {
            backend.stopScan()
            Qt.quit()
        }
    }
}

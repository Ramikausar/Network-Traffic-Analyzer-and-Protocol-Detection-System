"""Packet Explorer view for inspecting decoded protocol layers, summaries, and hex/ASCII dumps."""

from __future__ import annotations

from PySide6.QtCore import QItemSelection, QModelIndex, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QSplitter,
    QTableView,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from engine.packet_parser import ParsedPacketDetails, parse_packet_details
from engine.packet_record import PacketRecord
from ui.capture.packet_table_model import PacketTableModel


class PacketExplorerView(QWidget):
    """Wireshark-style three-pane inspector: packet list, protocol tree, and hex/ASCII bytes."""

    def __init__(self, packet_model: PacketTableModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = packet_model
        self._mono_font = QFont("Consolas", 10)
        self._build_ui()
        self._model.modelReset.connect(self._on_model_reset)
        self._model.rowsInserted.connect(self._on_rows_changed)
        self._model.rowsRemoved.connect(self._on_rows_changed)
        self._refresh_empty_state()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        title = QLabel("Packet Explorer")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Select any captured packet to inspect decoded headers, protocol classification, payload info, and raw hex/ASCII bytes."
        )
        subtitle.setObjectName("MutedText")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        self._empty_banner = QLabel(
            "No packets available to inspect yet. Start a capture in Live Capture (or load a PCAP in Phase 7) "
            "and click any packet row."
        )
        self._empty_banner.setObjectName("InfoChip")
        self._empty_banner.setWordWrap(True)
        layout.addWidget(self._empty_banner)

        self._warning_banner = QLabel("")
        self._warning_banner.setObjectName("WarningBanner")
        self._warning_banner.setWordWrap(True)
        self._warning_banner.setVisible(False)
        layout.addWidget(self._warning_banner)

        main_splitter = QSplitter(Qt.Orientation.Vertical)
        main_splitter.setChildrenCollapsible(False)

        # Top pane: Packet List Table
        self._table_view = QTableView()
        self._table_view.setModel(self._model)
        self._table_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table_view.setAlternatingRowColors(True)
        self._table_view.verticalHeader().setVisible(False)
        self._table_view.verticalHeader().setDefaultSectionSize(25)
        self._table_view.setShowGrid(False)

        header = self._table_view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col_idx, width in enumerate((60, 100, 165, 165, 70, 70, 90, 78, 110, 88)):
            self._table_view.setColumnWidth(col_idx, width)

        self._table_view.selectionModel().selectionChanged.connect(self._on_selection_changed)
        main_splitter.addWidget(self._table_view)

        # Bottom pane: Protocol Tree + Hex/ASCII Tabs
        bottom_splitter = QSplitter(Qt.Orientation.Horizontal)
        bottom_splitter.setChildrenCollapsible(False)

        tree_card = QFrame()
        tree_card.setObjectName("Card")
        tree_layout = QVBoxLayout(tree_card)
        tree_layout.setContentsMargins(12, 12, 12, 12)
        tree_layout.setSpacing(8)
        tree_header = QLabel("Protocol Layers & Header Breakdown")
        tree_header.setObjectName("SectionTitle")
        tree_layout.addWidget(tree_header)

        self._tree = QTreeWidget()
        self._tree.setHeaderLabels(["Field / Layer", "Value"])
        self._tree.setColumnWidth(0, 230)
        self._tree.setAlternatingRowColors(True)
        tree_layout.addWidget(self._tree, 1)
        bottom_splitter.addWidget(tree_card)

        bytes_card = QFrame()
        bytes_card.setObjectName("Card")
        bytes_layout = QVBoxLayout(bytes_card)
        bytes_layout.setContentsMargins(12, 12, 12, 12)
        bytes_layout.setSpacing(8)
        bytes_header = QLabel("Raw Bytes & Payload Inspector")
        bytes_header.setObjectName("SectionTitle")
        bytes_layout.addWidget(bytes_header)

        self._bytes_tabs = QTabWidget()

        self._hex_ascii_edit = self._make_monospace_viewer()
        self._hex_only_edit = self._make_monospace_viewer()
        self._ascii_payload_edit = self._make_monospace_viewer()

        self._bytes_tabs.addTab(self._hex_ascii_edit, "Hex + ASCII")
        self._bytes_tabs.addTab(self._hex_only_edit, "Hexadecimal")
        self._bytes_tabs.addTab(self._ascii_payload_edit, "ASCII / Payload")
        bytes_layout.addWidget(self._bytes_tabs, 1)
        bottom_splitter.addWidget(bytes_card)

        bottom_splitter.setSizes([520, 520])
        main_splitter.addWidget(bottom_splitter)
        main_splitter.setSizes([240, 420])

        layout.addWidget(main_splitter, 1)

    def _make_monospace_viewer(self) -> QPlainTextEdit:
        editor = QPlainTextEdit()
        editor.setReadOnly(True)
        editor.setFont(self._mono_font)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        return editor

    def select_row(self, row: int) -> None:
        """Programmatically select and inspect a specific row in the packet table."""
        if not (0 <= row < self._model.rowCount()):
            return
        index = self._model.index(row, 0)
        self._table_view.selectRow(row)
        self._table_view.scrollTo(index)
        pkt = self._model.packet_at(row)
        if pkt is not None:
            self.inspect_packet(pkt)

    def _on_selection_changed(self, selected: QItemSelection, _deselected: QItemSelection) -> None:
        indexes = selected.indexes()
        if not indexes:
            return
        row = indexes[0].row()
        pkt = self._model.packet_at(row)
        if pkt is not None:
            self.inspect_packet(pkt)

    def inspect_packet(self, record: PacketRecord) -> None:
        """Parse and render detailed headers, payload metadata, and hex/ASCII views."""
        details: ParsedPacketDetails = parse_packet_details(record)
        self._populate_tree(details)
        self._hex_ascii_edit.setPlainText(details.hex_dump)
        self._hex_only_edit.setPlainText(details.hex_only)
        self._ascii_payload_edit.setPlainText(
            f"=== Payload Summary ===\n{details.payload_note}\n\n"
            f"=== Payload Preview ===\n{details.payload_preview}\n\n"
            f"=== Full Packet ASCII ===\n{details.ascii_only}"
        )

        notices: list[str] = []
        if details.is_encrypted:
            notices.append(
                "Encrypted Traffic: HTTPS/TLS or SSH application payload cannot be read without appropriate decryption keys."
            )
        if details.is_truncated or details.decode_warning:
            notices.append(details.decode_warning or "Packet data appears truncated or incomplete.")

        if notices:
            self._warning_banner.setText("  •  ".join(notices))
            self._warning_banner.setVisible(True)
        else:
            self._warning_banner.clear()
            self._warning_banner.setVisible(False)

    def _populate_tree(self, details: ParsedPacketDetails) -> None:
        self._tree.clear()

        summary_item = QTreeWidgetItem(["Packet Summary", f"Packet #{details.summary[0][1]}"])
        for key, val in details.summary:
            summary_item.addChild(QTreeWidgetItem([key, val]))
        self._tree.addTopLevelItem(summary_item)
        summary_item.setExpanded(True)

        for layer in details.layers:
            layer_item = QTreeWidgetItem([layer.name, layer.summary])
            for key, val in layer.fields:
                layer_item.addChild(QTreeWidgetItem([key, val]))
            self._tree.addTopLevelItem(layer_item)
            layer_item.setExpanded(True)

        payload_item = QTreeWidgetItem(["Payload Information", details.payload_note])
        payload_item.addChild(QTreeWidgetItem(["Payload Length", f"{details.payload_size} bytes"]))
        payload_item.addChild(QTreeWidgetItem(["Preview", details.payload_preview[:160]]))
        self._tree.addTopLevelItem(payload_item)

    def _on_model_reset(self) -> None:
        self._tree.clear()
        self._hex_ascii_edit.clear()
        self._hex_only_edit.clear()
        self._ascii_payload_edit.clear()
        self._warning_banner.setVisible(False)
        self._refresh_empty_state()

    def _on_rows_changed(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        self._refresh_empty_state()

    def _refresh_empty_state(self) -> None:
        has_rows = self._model.rowCount() > 0
        self._empty_banner.setVisible(not has_rows)

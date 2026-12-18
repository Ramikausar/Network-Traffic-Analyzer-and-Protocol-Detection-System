"""Packet Explorer view: non-destructive filter/search plus decoded header/hex inspection."""

from __future__ import annotations

from PySide6.QtCore import QItemSelection, QModelIndex, Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from engine.packet_filter import (
    FILTER_SYNTAX_HELP,
    FilterCriteria,
    PacketFilter,
    PacketFilterError,
    build_packet_filter,
    parse_optional_packet_size,
    parse_optional_port,
)
from engine.packet_parser import ParsedPacketDetails, parse_packet_details
from engine.packet_record import PacketRecord
from ui.capture.packet_table_model import PacketTableModel
from ui.packets.filtered_packet_table_model import FilteredPacketTableModel

PROTOCOL_FILTER_CHOICES: tuple[tuple[str, str], ...] = (
    ("All protocols", ""),
    ("TCP (transport)", "tcp"),
    ("UDP (transport)", "udp"),
    ("DNS", "dns"),
    ("HTTP", "http"),
    ("HTTPS/TLS (verified)", "https"),
    ("SSH", "ssh"),
    ("FTP", "ftp"),
    ("DHCP", "dhcp"),
    ("NTP", "ntp"),
    ("ICMP", "icmp"),
    ("ICMPv6", "icmpv6"),
    ("ARP", "arp"),
    ("IPv4", "ipv4"),
    ("IPv6", "ipv6"),
    ("Ethernet", "ethernet"),
    ("Unknown", "unknown"),
    ("Not Decoded", "not_decoded"),
)

_COLUMN_WIDTHS: tuple[int, ...] = (60, 100, 165, 165, 70, 70, 90, 78, 110, 88)


class PacketExplorerView(QWidget):
    """Three-pane inspector with a validated, non-destructive filter and search bar."""

    def __init__(self, packet_model: PacketTableModel, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._model = packet_model
        self._filtered_model = FilteredPacketTableModel(packet_model, self)
        self._mono_font = QFont("Consolas", 10)
        self._current_filter: PacketFilter | None = None
        self._filters_collapsed = False
        self._build_ui()
        self._model.modelReset.connect(self._on_model_reset)
        self._model.rowsInserted.connect(self._on_source_rows_inserted)
        self._model.rowsRemoved.connect(self._on_source_rows_removed)
        self._refresh_empty_state()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(10)

        title = QLabel("Packet Explorer")
        title.setObjectName("PageTitle")
        self._filter_status = QLabel("")
        self._filter_status.setObjectName("InfoChip")
        self._filter_status.setToolTip(
            "Number of matching packets currently shown out of packets retained in memory."
        )
        self._toggle_filters_btn = QPushButton("Hide Filters")
        self._toggle_filters_btn.setToolTip(
            "Collapse the filter panel to show more packet rows; active filters stay applied."
        )
        self._toggle_filters_btn.clicked.connect(self._toggle_filters_panel)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        title_row.addWidget(title)
        title_row.addStretch(1)
        title_row.addWidget(self._toggle_filters_btn)
        title_row.addWidget(self._filter_status)
        layout.addLayout(title_row)

        subtitle = QLabel(
            "Filter and search retained packets without changing captured data, then select a row to inspect "
            "decoded headers, protocol classification, payload info, and raw hex/ASCII bytes."
        )
        subtitle.setObjectName("MutedText")
        subtitle.setWordWrap(True)
        layout.addWidget(subtitle)

        self._filter_card = self._build_filter_card()
        layout.addWidget(self._filter_card)

        self._empty_banner = QLabel(
            "No packets available to inspect yet. Start a capture in Live Capture (or load a PCAP in Phase 7) "
            "and click any packet row."
        )
        self._empty_banner.setObjectName("InfoChip")
        self._empty_banner.setWordWrap(True)
        layout.addWidget(self._empty_banner)

        self._no_match_banner = QLabel(
            "No retained packets match the current filters. Adjust the filters or click Clear Filters — "
            "the original captured packets have not been changed."
        )
        self._no_match_banner.setObjectName("InfoChip")
        self._no_match_banner.setWordWrap(True)
        self._no_match_banner.setVisible(False)
        layout.addWidget(self._no_match_banner)

        self._warning_banner = QLabel("")
        self._warning_banner.setObjectName("WarningBanner")
        self._warning_banner.setWordWrap(True)
        self._warning_banner.setVisible(False)
        layout.addWidget(self._warning_banner)

        main_splitter = QSplitter(Qt.Orientation.Vertical)
        main_splitter.setChildrenCollapsible(False)

        # Top pane: Packet List Table
        self._table_view = QTableView()
        self._table_view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table_view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table_view.setAlternatingRowColors(True)
        self._table_view.verticalHeader().setVisible(False)
        self._table_view.verticalHeader().setDefaultSectionSize(25)
        self._table_view.setShowGrid(False)
        self._set_table_model(self._model)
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
        main_splitter.setSizes([220, 300])

        layout.addWidget(main_splitter, 1)

    def _build_filter_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(7)

        expression_row = QHBoxLayout()
        expression_row.setSpacing(8)
        expression_col = QVBoxLayout()
        expression_col.setSpacing(3)
        expression_col.addWidget(self._make_field_label("FILTER EXPRESSION"))
        self._expression_edit = QLineEdit()
        self._expression_edit.setPlaceholderText(
            "e.g. tcp && ip.addr == 192.168.1.10   |   udp.port == 53   |   frame.len >= 500"
        )
        self._expression_edit.setToolTip(
            "Simple Wireshark-inspired filter subset. Click Syntax Help for the exact supported fields and operators."
        )
        self._expression_edit.setClearButtonEnabled(True)
        self._expression_edit.returnPressed.connect(self.apply_filters)
        expression_col.addWidget(self._expression_edit)
        expression_row.addLayout(expression_col, 1)

        self._apply_btn = QPushButton("Apply Filters")
        self._apply_btn.setObjectName("PrimaryButton")
        self._apply_btn.setToolTip(
            "Validate and apply the expression plus all populated structured filters "
            "(pressing Enter in a field also applies)."
        )
        self._apply_btn.clicked.connect(self.apply_filters)
        self._clear_btn = QPushButton("Clear Filters")
        self._clear_btn.setToolTip(
            "Clear the expression, structured filters, and search text; retained packets are never changed."
        )
        self._clear_btn.clicked.connect(self.clear_filters)
        self._help_btn = QPushButton("Syntax Help")
        self._help_btn.setToolTip("Show the documented filter expression subset supported by this application.")
        self._help_btn.clicked.connect(self._show_syntax_help)
        for button in (self._apply_btn, self._clear_btn, self._help_btn):
            expression_row.addWidget(button, 0, Qt.AlignmentFlag.AlignBottom)
        layout.addLayout(expression_row)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(3)
        for col in range(4):
            grid.setColumnStretch(col, 1)

        self._src_ip_edit = self._make_filter_line_edit(
            "e.g. 192.168.1.10",
            "Exact IPv4 or IPv6 source address (no CIDR ranges or hostnames).",
        )
        self._dst_ip_edit = self._make_filter_line_edit(
            "e.g. 8.8.8.8",
            "Exact IPv4 or IPv6 destination address (no CIDR ranges or hostnames).",
        )
        self._protocol_combo = QComboBox()
        self._protocol_combo.setToolTip(
            "Filter by decoded protocol. TCP/UDP match transport layers (including decoded application protocols "
            "over them). Port-based inferred hints are never matched as verified protocols."
        )
        for label, value in PROTOCOL_FILTER_CHOICES:
            self._protocol_combo.addItem(label, value)
        self._protocol_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._protocol_combo.setMinimumContentsLength(12)
        self._search_edit = self._make_filter_line_edit(
            "IP, port, protocol, flags, ASCII payload...",
            "Case-insensitive substring search over packet metadata and printable ASCII payload bytes.",
        )
        self._src_port_edit = self._make_filter_line_edit("0–65535", "Exact source port (0–65535).")
        self._dst_port_edit = self._make_filter_line_edit("0–65535", "Exact destination port (0–65535).")
        self._min_size_edit = self._make_filter_line_edit(
            "Any", "Minimum packet length in bytes, inclusive (0 or greater)."
        )
        self._max_size_edit = self._make_filter_line_edit(
            "Any", "Maximum packet length in bytes, inclusive (0 or greater)."
        )

        grid.addWidget(self._make_field_label("SOURCE IP"), 0, 0)
        grid.addWidget(self._make_field_label("DESTINATION IP"), 0, 1)
        grid.addWidget(self._make_field_label("PROTOCOL"), 0, 2)
        grid.addWidget(self._make_field_label("SEARCH PACKET INFO"), 0, 3)
        grid.addWidget(self._src_ip_edit, 1, 0)
        grid.addWidget(self._dst_ip_edit, 1, 1)
        grid.addWidget(self._protocol_combo, 1, 2)
        grid.addWidget(self._search_edit, 1, 3)
        grid.addWidget(self._make_field_label("SOURCE PORT"), 2, 0)
        grid.addWidget(self._make_field_label("DESTINATION PORT"), 2, 1)
        grid.addWidget(self._make_field_label("MIN SIZE (BYTES)"), 2, 2)
        grid.addWidget(self._make_field_label("MAX SIZE (BYTES)"), 2, 3)
        grid.addWidget(self._src_port_edit, 3, 0)
        grid.addWidget(self._dst_port_edit, 3, 1)
        grid.addWidget(self._min_size_edit, 3, 2)
        grid.addWidget(self._max_size_edit, 3, 3)
        layout.addLayout(grid)

        self._filter_error = QLabel("")
        self._filter_error.setObjectName("ErrorBanner")
        self._filter_error.setWordWrap(True)
        self._filter_error.setVisible(False)
        layout.addWidget(self._filter_error)

        hint = QLabel(
            "Subset syntax (not full Wireshark): see Syntax Help for supported fields/operators. "
            "Combine with &&, ||, ! and ( )."
        )
        hint.setObjectName("MutedText")
        hint.setWordWrap(True)
        hint.setToolTip(FILTER_SYNTAX_HELP)
        layout.addWidget(hint)
        return card

    def _toggle_filters_panel(self) -> None:
        self._filters_collapsed = not self._filters_collapsed
        self._filter_card.setVisible(not self._filters_collapsed)
        if self._filters_collapsed:
            self._toggle_filters_btn.setText("Show Filters")
            self._toggle_filters_btn.setToolTip(
                "Expand the filter panel; active filters and results are preserved while collapsed."
            )
        else:
            self._toggle_filters_btn.setText("Hide Filters")
            self._toggle_filters_btn.setToolTip(
                "Collapse the filter panel to show more packet rows; active filters stay applied."
            )

    @staticmethod
    def _make_field_label(text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("StatLabel")
        return label

    def _make_filter_line_edit(self, placeholder: str, tooltip: str) -> QLineEdit:
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        edit.setToolTip(tooltip)
        edit.setClearButtonEnabled(True)
        edit.returnPressed.connect(self.apply_filters)
        return edit

    def _make_monospace_viewer(self) -> QPlainTextEdit:
        editor = QPlainTextEdit()
        editor.setReadOnly(True)
        editor.setFont(self._mono_font)
        editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        return editor

    def _set_table_model(self, model: PacketTableModel | FilteredPacketTableModel) -> None:
        previous_selection = self._table_view.selectionModel()
        if previous_selection is not None:
            try:
                previous_selection.selectionChanged.disconnect(self._on_selection_changed)
            except (RuntimeError, TypeError):
                pass
        self._table_view.setModel(model)
        self._apply_column_widths()
        selection_model = self._table_view.selectionModel()
        if selection_model is not None:
            selection_model.selectionChanged.connect(self._on_selection_changed)

    def _apply_column_widths(self) -> None:
        header = self._table_view.horizontalHeader()
        header.setStretchLastSection(True)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for col_idx, width in enumerate(_COLUMN_WIDTHS):
            self._table_view.setColumnWidth(col_idx, width)

    def apply_filters(self) -> None:
        """Validate controls and apply filters non-destructively; invalid input keeps prior results."""
        try:
            criteria = FilterCriteria(
                src_ip=self._src_ip_edit.text().strip(),
                dst_ip=self._dst_ip_edit.text().strip(),
                protocol=str(self._protocol_combo.currentData() or ""),
                src_port=parse_optional_port(self._src_port_edit.text(), field_label="Source port"),
                dst_port=parse_optional_port(self._dst_port_edit.text(), field_label="Destination port"),
                min_size=parse_optional_packet_size(
                    self._min_size_edit.text(), field_label="Minimum packet size"
                ),
                max_size=parse_optional_packet_size(
                    self._max_size_edit.text(), field_label="Maximum packet size"
                ),
                search_text=self._search_edit.text(),
                expression=self._expression_edit.text(),
            )
            new_filter = build_packet_filter(criteria)
        except PacketFilterError as exc:
            self._filter_error.setText(f"Filter not applied: {exc}")
            self._filter_error.setVisible(True)
            return

        self._filter_error.clear()
        self._filter_error.setVisible(False)
        self._current_filter = new_filter if new_filter.is_active else None
        self._clear_inspector()
        if self._current_filter is not None:
            self._filtered_model.set_filter(self._current_filter)
            self._set_table_model(self._filtered_model)
        else:
            self._filtered_model.set_filter(None)
            self._set_table_model(self._model)
        self._refresh_empty_state()

    def clear_filters(self) -> None:
        """Reset every filter control and show all retained packets again (source data untouched)."""
        for edit in (
            self._expression_edit,
            self._src_ip_edit,
            self._dst_ip_edit,
            self._search_edit,
            self._src_port_edit,
            self._dst_port_edit,
            self._min_size_edit,
            self._max_size_edit,
        ):
            edit.clear()
        self._protocol_combo.setCurrentIndex(0)
        self._filter_error.clear()
        self._filter_error.setVisible(False)
        self._current_filter = None
        self._filtered_model.set_filter(None)
        self._clear_inspector()
        self._set_table_model(self._model)
        self._refresh_empty_state()

    def _show_syntax_help(self) -> None:
        QMessageBox.information(self, "Supported Filter Syntax", FILTER_SYNTAX_HELP)

    def select_row(self, row: int) -> None:
        """Select and inspect a source-model row; if filtered out, inspect without changing filters."""
        if not (0 <= row < self._model.rowCount()):
            return
        packet = self._model.packet_at(row)
        if packet is None:
            return
        if self._current_filter is not None:
            visible_row = self._filtered_model.proxy_row_for_source_row(row)
            if visible_row < 0:
                self.inspect_packet(packet)
                return
            index = self._filtered_model.index(visible_row, 0)
            self._table_view.selectRow(visible_row)
            self._table_view.scrollTo(index)
            self.inspect_packet(packet)
        else:
            index = self._model.index(row, 0)
            self._table_view.selectRow(row)
            self._table_view.scrollTo(index)
            self.inspect_packet(packet)

    def _on_selection_changed(self, selected: QItemSelection, _deselected: QItemSelection) -> None:
        indexes = selected.indexes()
        if not indexes:
            return
        row = indexes[0].row()
        if self._current_filter is not None:
            packet = self._filtered_model.packet_at(row)
        else:
            packet = self._model.packet_at(row)
        if packet is not None:
            self.inspect_packet(packet)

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

    def _clear_inspector(self) -> None:
        self._tree.clear()
        self._hex_ascii_edit.clear()
        self._hex_only_edit.clear()
        self._ascii_payload_edit.clear()
        self._warning_banner.clear()
        self._warning_banner.setVisible(False)

    def _on_model_reset(self) -> None:
        self._clear_inspector()
        if self._current_filter is not None:
            self._filtered_model.rebuild()
        self._refresh_empty_state()

    def _on_source_rows_inserted(self, _parent: QModelIndex, first: int, last: int) -> None:
        if self._current_filter is not None:
            self._filtered_model.append_source_rows(first, last)
        self._refresh_empty_state()

    def _on_source_rows_removed(self, _parent: QModelIndex, _first: int, _last: int) -> None:
        if self._current_filter is not None:
            self._filtered_model.rebuild()
            self._clear_inspector()
        self._refresh_empty_state()

    def _refresh_empty_state(self) -> None:
        source_count = self._model.rowCount()
        filter_active = self._current_filter is not None
        visible_count = self._filtered_model.rowCount() if filter_active else source_count
        if filter_active:
            self._filter_status.setText(
                f"Showing {visible_count:,} of {source_count:,} retained packets (filters active)."
            )
        else:
            self._filter_status.setText(f"Showing {source_count:,} of {source_count:,} retained packets.")
        self._empty_banner.setVisible(source_count == 0)
        self._no_match_banner.setVisible(source_count > 0 and filter_active and visible_count == 0)

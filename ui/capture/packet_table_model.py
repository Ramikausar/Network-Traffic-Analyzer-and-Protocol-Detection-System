"""Bounded virtualized table model for displaying captured packets."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QFont

from engine.packet_record import PacketRecord


class PacketTableModel(QAbstractTableModel):
    """QAbstractTableModel backed by a bounded list of PacketRecord objects."""

    COLUMNS: tuple[str, ...] = (
        "#",
        "Time",
        "Source IP",
        "Destination IP",
        "Src Port",
        "Dst Port",
        "Protocol",
        "Length",
        "TCP Flags",
        "Direction",
    )

    def __init__(self, max_packets: int = 50000, parent: Any = None) -> None:
        super().__init__(parent)
        self._max_packets = max(1000, max_packets)
        self._rows: list[PacketRecord] = []
        self._mono_font = QFont("Consolas", 9)

    def set_max_packets(self, max_packets: int) -> None:
        """Update maximum retained rows and trim oldest rows if needed."""
        self._max_packets = max(1000, max_packets)
        self._trim_excess()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self.COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self.COLUMNS):
                return self.COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row_idx = index.row()
        col_idx = index.column()
        if not (0 <= row_idx < len(self._rows)):
            return None

        pkt = self._rows[row_idx]
        if role == Qt.ItemDataRole.DisplayRole:
            if col_idx == 0:
                return pkt.index
            if col_idx == 1:
                return pkt.time_str
            if col_idx == 2:
                return pkt.src_ip
            if col_idx == 3:
                return pkt.dst_ip
            if col_idx == 4:
                return str(pkt.src_port) if pkt.src_port is not None else "—"
            if col_idx == 5:
                return str(pkt.dst_port) if pkt.dst_port is not None else "—"
            if col_idx == 6:
                return pkt.protocol
            if col_idx == 7:
                return f"{pkt.length} B"
            if col_idx == 8:
                return pkt.tcp_flags or "—"
            if col_idx == 9:
                return pkt.direction
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col_idx in (0, 4, 5, 7):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        elif role == Qt.ItemDataRole.FontRole:
            if col_idx in (1, 2, 3, 4, 5):
                return self._mono_font
        return None

    def append_packets(self, records: list[PacketRecord]) -> None:
        """Append a batch of packets, evicting oldest entries if over max_packets."""
        if not records:
            return

        if len(records) >= self._max_packets:
            records = records[-self._max_packets :]

        overflow = (len(self._rows) + len(records)) - self._max_packets
        if overflow > 0 and self._rows:
            remove_count = min(overflow, len(self._rows))
            self.beginRemoveRows(QModelIndex(), 0, remove_count - 1)
            del self._rows[:remove_count]
            self.endRemoveRows()

        start = len(self._rows)
        end = start + len(records) - 1
        self.beginInsertRows(QModelIndex(), start, end)
        self._rows.extend(records)
        self.endInsertRows()

    def clear(self) -> None:
        """Remove all rows from the table model."""
        if not self._rows:
            return
        self.beginResetModel()
        self._rows.clear()
        self.endResetModel()

    def packet_at(self, row: int) -> PacketRecord | None:
        """Return the PacketRecord at the given table row, if valid."""
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def all_packets(self) -> tuple[PacketRecord, ...]:
        """Return an immutable snapshot of currently retained packets."""
        return tuple(self._rows)

    def _trim_excess(self) -> None:
        overflow = len(self._rows) - self._max_packets
        if overflow > 0:
            self.beginRemoveRows(QModelIndex(), 0, overflow - 1)
            del self._rows[:overflow]
            self.endRemoveRows()

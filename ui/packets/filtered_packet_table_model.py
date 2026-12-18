"""Read-only filtered snapshot model used by Packet Explorer's filter/search view."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt

from engine.packet_filter import PacketFilter
from engine.packet_record import PacketRecord
from ui.capture.packet_table_model import PacketTableModel


class FilteredPacketTableModel(QAbstractTableModel):
    """Display matching packets while delegating formatting to the source table model.

    This model never edits or removes rows in the underlying ``PacketTableModel``.
    It stores source row numbers for packets that matched a compiled ``PacketFilter``
    and rebuilds that mapping when the filter changes or source rows are removed.
    """

    def __init__(self, source_model: PacketTableModel, parent: Any = None) -> None:
        super().__init__(parent)
        self._source = source_model
        self._packet_filter: PacketFilter | None = None
        self._source_rows: tuple[int, ...] = ()

    def set_filter(self, packet_filter: PacketFilter | None) -> None:
        """Set the active compiled filter and rebuild the snapshot mapping."""
        self._packet_filter = packet_filter
        self.rebuild()

    def rebuild(self) -> None:
        """Recompute the filtered source-row mapping from retained source packets."""
        if self._packet_filter is None or not self._packet_filter.is_active:
            new_rows: tuple[int, ...] = ()
        else:
            rows: list[int] = []
            for source_row, packet in enumerate(self._source.all_packets()):
                if self._packet_filter.matches(packet):
                    rows.append(source_row)
            new_rows = tuple(rows)
        self.beginResetModel()
        self._source_rows = new_rows
        self.endResetModel()

    def append_source_rows(self, first: int, last: int) -> None:
        """Incrementally test newly inserted source rows against the active filter."""
        if self._packet_filter is None or not self._packet_filter.is_active:
            return
        new_rows: list[int] = []
        for source_row in range(max(0, first), last + 1):
            packet = self._source.packet_at(source_row)
            if packet is not None and self._packet_filter.matches(packet):
                new_rows.append(source_row)
        if not new_rows:
            return
        start = len(self._source_rows)
        self.beginInsertRows(QModelIndex(), start, start + len(new_rows) - 1)
        self._source_rows = self._source_rows + tuple(new_rows)
        self.endInsertRows()

    def source_model(self) -> PacketTableModel:
        return self._source

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return len(self._source_rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.isValid():
            return 0
        return self._source.columnCount()

    def headerData(
        self,
        section: int,
        orientation: Qt.Orientation,
        role: int = Qt.ItemDataRole.DisplayRole,
    ) -> Any:
        return self._source.headerData(section, orientation, role)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        if not 0 <= row < len(self._source_rows):
            return None
        source_row = self._source_rows[row]
        source_index = self._source.index(source_row, index.column())
        return self._source.data(source_index, role)

    def packet_at(self, row: int) -> PacketRecord | None:
        """Return the filtered packet at a visible row without changing source data."""
        if 0 <= row < len(self._source_rows):
            return self._source.packet_at(self._source_rows[row])
        return None

    def source_row_at(self, row: int) -> int | None:
        """Map a visible filtered row to its original row number in the source model."""
        if 0 <= row < len(self._source_rows):
            return self._source_rows[row]
        return None

    def proxy_row_for_source_row(self, source_row: int) -> int:
        """Return the visible filtered row for a source row, or -1 if filtered out."""
        try:
            return self._source_rows.index(source_row)
        except ValueError:
            return -1

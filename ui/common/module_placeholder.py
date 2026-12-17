"""Honest status view for modules scheduled in upcoming development phases."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from app.navigation import NavItem


class ModulePlaceholderView(QWidget):
    """Displays an explicit, non-fabricated status screen for pending roadmap phases."""

    def __init__(self, item: NavItem, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._item = item
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(16)

        title = QLabel(self._item.title)
        title.setObjectName("PageTitle")
        subtitle = QLabel(self._item.subtitle)
        subtitle.setObjectName("MutedText")

        layout.addWidget(title)
        layout.addWidget(subtitle)

        card = QFrame()
        card.setObjectName("Card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(24, 24, 24, 24)
        card_layout.setSpacing(12)

        badge_row = QHBoxLayout()
        badge = QLabel(f"Scheduled for Phase {self._item.phase} — Not Yet Implemented")
        badge.setObjectName("InfoChip")
        badge_row.addWidget(badge)
        badge_row.addStretch(1)
        card_layout.addLayout(badge_row)

        desc = QLabel(
            f"{self._item.planned_summary}\n\n"
            "This view is intentionally left unpopulated during Phase 1 so that no "
            "fabricated statistics, dummy packets, or fake charts are presented."
        )
        desc.setWordWrap(True)
        card_layout.addWidget(desc)

        layout.addWidget(card)
        layout.addStretch(1)

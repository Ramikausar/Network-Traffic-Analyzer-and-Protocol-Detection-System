"""Settings view for configuring theme, performance bounds, and storage directories."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from app.settings import AppSettings, SettingsManager


class SettingsView(QWidget):
    """Form-based settings view backed by SettingsManager."""

    theme_changed = Signal(str)
    settings_saved = Signal(object)

    def __init__(self, settings_manager: SettingsManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._manager = settings_manager
        self._build_ui()
        self.sync_from_settings(self._manager.current)

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(18)

        title = QLabel("Settings")
        title.setObjectName("PageTitle")
        subtitle = QLabel("Manage appearance, UI refresh limits, and local storage directories.")
        subtitle.setObjectName("MutedText")
        layout.addWidget(title)
        layout.addWidget(subtitle)

        # Appearance Card
        appearance_card = QFrame()
        appearance_card.setObjectName("Card")
        app_layout = QVBoxLayout(appearance_card)
        app_layout.setContentsMargins(20, 18, 20, 18)
        app_layout.setSpacing(12)

        app_header = QLabel("Appearance")
        app_header.setObjectName("SectionTitle")
        app_layout.addWidget(app_header)

        app_form = QFormLayout()
        app_form.setSpacing(12)

        self._theme_combo = QComboBox()
        self._theme_combo.addItem("Dark Theme", "dark")
        self._theme_combo.addItem("Light Theme", "light")
        self._theme_combo.setToolTip("Switch between Light and Dark desktop themes.")
        app_form.addRow("Application Theme", self._theme_combo)
        app_layout.addLayout(app_form)
        layout.addWidget(appearance_card)

        # Capture & Performance Card
        perf_card = QFrame()
        perf_card.setObjectName("Card")
        perf_layout = QVBoxLayout(perf_card)
        perf_layout.setContentsMargins(20, 18, 20, 18)
        perf_layout.setSpacing(12)

        perf_header = QLabel("Capture & Performance Bounds")
        perf_header.setObjectName("SectionTitle")
        perf_layout.addWidget(perf_header)

        perf_form = QFormLayout()
        perf_form.setSpacing(12)

        self._refresh_spin = QSpinBox()
        self._refresh_spin.setRange(100, 2000)
        self._refresh_spin.setSingleStep(50)
        self._refresh_spin.setSuffix(" ms")
        self._refresh_spin.setToolTip("Interval between batched UI table and chart updates.")

        self._max_packets_spin = QSpinBox()
        self._max_packets_spin.setRange(1000, 500000)
        self._max_packets_spin.setSingleStep(5000)
        self._max_packets_spin.setToolTip("Maximum packet metadata records kept in memory.")

        perf_form.addRow("UI Refresh Interval", self._refresh_spin)
        perf_form.addRow("Max In-Memory Packets", self._max_packets_spin)
        perf_layout.addLayout(perf_form)
        layout.addWidget(perf_card)

        # Local Storage Card
        storage_card = QFrame()
        storage_card.setObjectName("Card")
        storage_layout = QVBoxLayout(storage_card)
        storage_layout.setContentsMargins(20, 18, 20, 18)
        storage_layout.setSpacing(12)

        storage_header = QLabel("Local Storage Paths")
        storage_header.setObjectName("SectionTitle")
        storage_layout.addWidget(storage_header)

        storage_form = QFormLayout()
        storage_form.setSpacing(12)

        self._captures_edit = QLineEdit()
        captures_btn = QPushButton("Browse...")
        captures_btn.clicked.connect(lambda: self._browse_dir(self._captures_edit, "Select Captures Directory"))
        captures_row = QHBoxLayout()
        captures_row.addWidget(self._captures_edit)
        captures_row.addWidget(captures_btn)

        self._reports_edit = QLineEdit()
        reports_btn = QPushButton("Browse...")
        reports_btn.clicked.connect(lambda: self._browse_dir(self._reports_edit, "Select Reports Directory"))
        reports_row = QHBoxLayout()
        reports_row.addWidget(self._reports_edit)
        reports_row.addWidget(reports_btn)

        storage_form.addRow("Captures Directory", captures_row)
        storage_form.addRow("Reports Directory", reports_row)
        storage_layout.addLayout(storage_form)
        layout.addWidget(storage_card)

        # Action Buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch(1)

        reset_btn = QPushButton("Reset to Defaults")
        reset_btn.clicked.connect(self._on_reset)
        save_btn = QPushButton("Save Settings")
        save_btn.setObjectName("PrimaryButton")
        save_btn.clicked.connect(self._on_save)

        btn_row.addWidget(reset_btn)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)
        layout.addStretch(1)

        scroll.setWidget(content)
        outer.addWidget(scroll)

    def sync_from_settings(self, settings: AppSettings) -> None:
        """Populate form inputs from the given AppSettings instance."""
        idx = self._theme_combo.findData(settings.theme)
        if idx >= 0:
            self._theme_combo.setCurrentIndex(idx)
        self._refresh_spin.setValue(settings.ui_refresh_interval_ms)
        self._max_packets_spin.setValue(settings.max_in_memory_packets)
        self._captures_edit.setText(settings.captures_dir)
        self._reports_edit.setText(settings.reports_dir)

    def _browse_dir(self, target: QLineEdit, caption: str) -> None:
        chosen = QFileDialog.getExistingDirectory(self, caption, target.text())
        if chosen:
            target.setText(chosen)

    def _on_save(self) -> None:
        captures_dir = self._captures_edit.text().strip()
        reports_dir = self._reports_edit.text().strip()
        if not captures_dir or not reports_dir:
            QMessageBox.warning(self, "Invalid Path", "Captures and Reports directories cannot be empty.")
            return

        new_settings = AppSettings(
            theme=str(self._theme_combo.currentData()),
            ui_refresh_interval_ms=self._refresh_spin.value(),
            max_in_memory_packets=self._max_packets_spin.value(),
            captures_dir=captures_dir,
            reports_dir=reports_dir,
        )
        saved = self._manager.save(new_settings)
        self.theme_changed.emit(saved.theme)
        self.settings_saved.emit(saved)
        QMessageBox.information(self, "Settings Saved", "Your settings have been saved to the local database.")

    def _on_reset(self) -> None:
        reply = QMessageBox.question(
            self,
            "Reset Settings",
            "Reset all settings back to their default values?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        defaults = self._manager.reset_to_defaults()
        self.sync_from_settings(defaults)
        self.theme_changed.emit(defaults.theme)
        self.settings_saved.emit(defaults)

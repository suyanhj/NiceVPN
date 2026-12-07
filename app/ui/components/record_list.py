"""Shared bounded record-list layout: only the records scroll, not the pager."""
from nicegui import ui


def record_list_frame():
    """Refreshable parent for a viewport and its optional sibling server pager."""
    return ui.column().classes("vpn-record-list-frame w-full")


def record_list_viewport(extra_classes: str = "", *, column: bool = False):
    """Bounded scroll viewport for object cards, with or without pagination."""
    element = ui.column() if column else ui.element("div")
    return element.classes(f"mgmt-record-list vpn-record-list-viewport w-full {extra_classes}".strip())

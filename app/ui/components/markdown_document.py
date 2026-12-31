# -*- coding: utf-8 -*-
"""可复用的本地 Marked Markdown 文档组件。"""

from nicegui import ui


class MarkdownDocument(ui.element, component="markdown_document.js"):
    """只传递 Markdown 原文，解析和安全渲染由浏览器负责。"""

    def __init__(self, content: str) -> None:
        super().__init__()
        self._props["content"] = content
        self.classes("vpn-markdown-document")

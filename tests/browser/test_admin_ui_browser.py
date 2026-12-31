# -*- coding: utf-8 -*-
"""真实 Chrome：桌面/窄屏、ECharts、菜单和表单 smoke。"""

from __future__ import annotations

import pytest
from nicegui.testing import Screen
from selenium.webdriver import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait


pytestmark = pytest.mark.nondestructive


ROUTES = (
    ("/", "仪表盘"),
    ("/users", "用户管理"),
    ("/groups", "组管理"),
    ("/peers", "对端站点"),
    ("/peers/manual", "对端部署说明"),
    ("/firewall", "防火墙规则"),
    ("/certs", "证书管理"),
    ("/services", "服务管理"),
    ("/settings", "系统设置"),
    ("/init", "安全接入平台初始化"),
)


def _click_q_tab(screen: Screen, label: str) -> None:
    """精确点击 Quasar Tab，避免 Screen.click 的子串匹配命中说明文字。"""

    tabs = screen.selenium.find_elements(By.CSS_SELECTOR, ".q-tab")
    target = next(
        (
            tab for tab in tabs
            if tab.is_displayed() and tab.text.strip() == label
        ),
        None,
    )
    assert target is not None, f"missing visible q-tab: {label}"
    target.click()
    screen.wait(0.2)


def _click_aria_button(screen: Screen, label: str) -> None:
    """点击仅图标按钮，使用 aria-label 保持无障碍语义与测试稳定性。"""

    button = screen.selenium.find_element(
        By.CSS_SELECTOR,
        f'button[aria-label="{label}"]',
    )
    assert button.is_displayed(), f"hidden aria button: {label}"
    screen.selenium.execute_script("arguments[0].click()", button)
    screen.wait(0.2)


def _assert_no_outer_horizontal_overflow(screen: Screen) -> None:
    result = screen.selenium.execute_script(
        """
        const root = document.documentElement;
        const body = document.body;
        return {
          inner: window.innerWidth,
          root: root.scrollWidth,
          body: body ? body.scrollWidth : 0,
        };
        """
    )
    widest = max(int(result["root"]), int(result["body"]))
    assert widest <= int(result["inner"]) + 2, result


@pytest.mark.parametrize("width,height", [(1440, 900), (390, 844)])
def test_all_primary_routes_have_no_outer_horizontal_overflow(
    screen: Screen,
    width: int,
    height: int,
) -> None:
    screen.selenium.set_window_size(width, height)

    for route, title in ROUTES:
        screen.open(route)
        screen.should_contain(title)
        screen.wait(0.2)
        duplicate_headers = screen.selenium.execute_script(
            "return document.querySelectorAll('.vpn-page-header').length"
        )
        assert int(duplicate_headers) == 0
        _assert_no_outer_horizontal_overflow(screen)


@pytest.mark.parametrize("width,height", [(1440, 900), (390, 844)])
def test_peer_manual_markdown_uses_consistent_geometry_and_safe_rendering(
    screen: Screen, width: int, height: int,
) -> None:
    """同一份 Markdown 在桌面/移动端安全渲染，代码框对齐且可折叠。"""
    screen.selenium.set_window_size(width, height)
    screen.open("/peers/manual")
    driver = screen.selenium
    wait = WebDriverWait(driver, 8)
    wait.until(lambda d: len(d.find_elements(By.CSS_SELECTOR, ".vpn-markdown-document h3")) == 10)
    document = driver.find_element(By.CSS_SELECTOR, ".vpn-markdown-document")
    assert "广州站点" in document.text
    assert "执行步骤" in document.text
    headings = document.find_elements(By.CSS_SELECTOR, "h3")
    assert [heading.text.split(".", 1)[0] for heading in headings] == [
        str(i) for i in range(1, 11)
    ]
    assert any("【服务端】" in heading.text for heading in headings)
    assert driver.execute_script("return window.vpnMarkdownUnsafe") is None
    assert not document.find_elements(By.CSS_SELECTOR, "script")

    optional = document.find_elements(By.CSS_SELECTOR, "details")
    assert len(optional) == 6
    for section in optional:
        assert section.get_dom_attribute("open") is None
        summary = section.find_element(By.CSS_SELECTOR, "summary")
        driver.execute_script("arguments[0].scrollIntoView({block:'center'})", summary)
        summary.click()
        wait.until(lambda _d: section.get_dom_attribute("open") is not None)

    geometry = driver.execute_script(
        """
        const root = document.querySelector('.vpn-markdown-document');
        const rect = el => el.getBoundingClientRect();
        return [...root.querySelectorAll('.vpn-markdown-code')].map(card => {
          const code = card.querySelector('pre');
          return {
            left: rect(card).left,
            right: rect(card).right,
            codeWidth: rect(code).width,
            innerScroll: getComputedStyle(code).overflowX,
            copy: card.querySelector('button').textContent,
          };
        });
        """
    )
    assert len(geometry) == len(headings)
    for key in ("left", "right", "codeWidth"):
        values = [row[key] for row in geometry]
        assert max(values) - min(values) <= 1, (key, geometry)
    assert all(row["codeWidth"] > 0 and row["innerScroll"] == "auto" for row in geometry)
    assert all(row["copy"] == "复制" for row in geometry)
    _assert_no_outer_horizontal_overflow(screen)

    # Test the native clipboard path on localhost without requiring OS clipboard permissions.
    driver.execute_script("""
        Object.defineProperty(navigator, 'clipboard', {
          configurable: true,
          value: { writeText: async text => { window.vpnMarkdownCopied = text; } },
        });
        window.vpnClipboard = { copy: async text => { window.vpnMarkdownCopied = text; return true; } };
    """)
    code = document.find_element(By.CSS_SELECTOR, ".vpn-markdown-code pre code")
    button = document.find_element(By.CSS_SELECTOR, ".vpn-markdown-code button")
    expected = driver.execute_script("return arguments[0].textContent.replace(/\\n$/, '')", code)
    driver.execute_script("arguments[0].scrollIntoView({block:'center'})", button)
    button.click()
    wait.until(lambda d: d.execute_script("return window.vpnMarkdownCopied") == expected)

    first = optional[0]
    summary = first.find_element(By.CSS_SELECTOR, "summary")
    driver.execute_script("arguments[0].scrollIntoView({block:'center'})", summary)
    summary.click()
    wait.until(lambda _d: first.get_dom_attribute("open") is None)
    assert optional[1].get_dom_attribute("open") is not None


def test_user_bulk_tooltips_follow_selection(screen: Screen) -> None:
    """Real hover text must describe the enabled action, not the old disabled hint."""
    screen.selenium.set_window_size(1440, 900)
    screen.open("/users")
    screen.should_contain("用户管理")
    driver = screen.selenium
    wait = WebDriverWait(driver, 8)
    # AG Grid draws the checkbox via its wrapper; the native input is transparent.
    # Locate the actual row input without Selenium's visibility filter, which
    # excludes opacity:0 inputs. Exclude the header checkbox.
    checkbox = wait.until(lambda d: next(iter(d.find_elements(
        By.CSS_SELECTOR, ".users-data-region .ag-row input.ag-checkbox-input[type='checkbox']"
    )), None))
    labels = ("批量下载", "批量启用", "批量停用", "批量重置连接",
              "批量关联标签", "批量切换组", "批量重置绑定", "批量删除")

    def button(label):
        return driver.find_element(By.CSS_SELECTOR, f'button[aria-label="{label}"]')

    def hover_expect(label, text):
        ActionChains(driver).move_to_element(button(label)).perform()
        wait.until(lambda d: any(
            e.is_displayed() and e.text.strip() == text
            for e in d.find_elements(By.CSS_SELECTOR, ".q-tooltip")))
        ActionChains(driver).move_to_element(
            driver.find_element(By.CSS_SELECTOR, ".vpn-bulk-bar__count")).perform()

    wait.until(lambda d: not button("批量下载").is_enabled())
    hover_expect("批量下载", "请先选择用户")
    driver.execute_script("arguments[0].click()", checkbox)
    wait.until(lambda d: "已选择 1 项" in d.find_element(By.CSS_SELECTOR, ".vpn-bulk-bar__count").text)
    for label in labels:
        wait.until(lambda d: button(label).is_enabled())
        hover_expect(label, label)
    driver.execute_script("arguments[0].click()", checkbox)
    wait.until(lambda d: "已选择 0 项" in d.find_element(By.CSS_SELECTOR, ".vpn-bulk-bar__count").text)
    wait.until(lambda d: not button("批量下载").is_enabled())
    hover_expect("批量下载", "请先选择用户")
    hover_expect("刷新用户列表", "刷新用户列表")


def test_group_list_scrolls_last_record_above_fixed_pager(screen: Screen) -> None:
    """Real layout regression: overflow belongs to records, never the footer."""
    screen.selenium.set_window_size(1440, 768)
    screen.open("/groups")
    screen.should_contain("用户组列表")
    screen.should_contain("滚动测试组 22")
    driver = screen.selenium
    result = driver.execute_script(
        """
        const frame = document.querySelector('.vpn-record-list-frame');
        const body = frame.querySelector('.vpn-record-list-viewport');
        const pager = frame.querySelector(':scope > .vpn-server-pager');
        const head = frame.parentElement.querySelector('.mgmt-list-head');
        const last = body.lastElementChild;
        const before = pager.getBoundingClientRect().top;
        const headerBefore = head.getBoundingClientRect().top;
        body.scrollTop = body.scrollHeight;
        return {
          maxScroll: body.scrollHeight - body.clientHeight,
          scrolled: body.scrollTop,
          frameOverflow: getComputedStyle(frame).overflowY,
          viewportOverflow: getComputedStyle(body).overflowY,
          viewportBottom: body.getBoundingClientRect().bottom,
          lastTop: last.getBoundingClientRect().top,
          lastBottom: last.getBoundingClientRect().bottom,
          pagerTop: pager.getBoundingClientRect().top,
          pagerBefore: before,
          headerTop: head.getBoundingClientRect().top,
          headerBefore,
        };
        """
    )
    assert result["maxScroll"] > 0 and result["scrolled"] > 0, result
    assert result["frameOverflow"] == "hidden", result
    assert result["viewportOverflow"] == "auto", result
    assert result["lastBottom"] <= result["viewportBottom"] + 2, result
    assert result["lastBottom"] <= result["pagerTop"] + 2, result
    assert result["lastTop"] < result["lastBottom"], result
    assert abs(result["pagerTop"] - result["pagerBefore"]) <= 1, result
    assert abs(result["headerTop"] - result["headerBefore"]) <= 1, result

    # The shared page-size selector and page navigation still work.
    _click_aria_button(screen, "选择每页条数")
    menu = WebDriverWait(driver, 5).until(
        lambda d: next((e for e in d.find_elements(By.CSS_SELECTOR, ".vpn-server-pager-menu__item")
                        if e.is_displayed() and e.text.strip() == "20"), None)
    )
    menu.click()
    WebDriverWait(driver, 5).until(
        lambda d: "1 至 20 共 24" in d.execute_script(
            "return document.querySelector('.vpn-server-pager__range')?.textContent || ''"
        )
    )
    _click_aria_button(screen, "下一页")
    WebDriverWait(driver, 5).until(
        lambda d: "21 至 24 共 24" in d.execute_script(
            "return document.querySelector('.vpn-server-pager__range')?.textContent || ''"
        )
    )
    assert driver.execute_script(
        "return document.querySelector('.vpn-record-list-viewport').scrollTop"
    ) == 0


def test_certificate_status_set_filter_opens_and_searches_values(
    screen: Screen,
) -> None:
    """Community 自定义 Set Filter 能从状态列表中搜索并多选。"""

    screen.selenium.set_window_size(1280, 900)
    screen.open("/certs")
    screen.should_contain("证书管理")
    screen.wait(0.4)

    grid_geometry = screen.selenium.execute_script(
        """
        const describe = (selector) => {
          const el = document.querySelector(selector);
          if (!el) return null;
          const rect = el.getBoundingClientRect();
          const style = getComputedStyle(el);
          return {
            top: rect.top,
            bottom: rect.bottom,
            height: rect.height,
            paddingTop: style.paddingTop,
            paddingBottom: style.paddingBottom,
            boxSizing: style.boxSizing,
            overflow: style.overflow,
          };
        };
        const grid = describe('.certs-page--v2 .vpn-data-grid__grid');
        if (!grid) return null;
        return {
          height: grid.height,
          bottomGap: window.innerHeight - grid.bottom,
          innerHeight: window.innerHeight,
          qPage: describe('.q-page'),
          niceguiContent: describe('.nicegui-content'),
          vpnShell: describe('.vpn-shell'),
          certsPage: describe('.certs-page--v2'),
          dataRegion: describe('.certs-data-region'),
          grid,
        };
        """
    )
    assert grid_geometry is not None
    # 回归目标不是某个固定像素高度，而是 Grid 真正吃满 data region，
    # 同时分页栏保持在视口底部安全区内。
    grid_height = float(grid_geometry["height"])
    region_height = float(grid_geometry["dataRegion"]["height"])
    assert grid_height >= 300, grid_geometry
    assert abs(grid_height - region_height) <= 2, grid_geometry
    assert 0 <= float(grid_geometry["bottomGap"]) <= 48, grid_geometry

    header = screen.selenium.find_element(
        By.CSS_SELECTOR,
        '.ag-header-cell[col-id="status_label"]',
    )
    filter_button = header.find_element(
        By.CSS_SELECTOR,
        ".ag-header-cell-filter-button",
    )
    screen.selenium.execute_script("arguments[0].click()", filter_button)
    screen.wait(0.2)

    popup = screen.selenium.find_element(By.CSS_SELECTOR, ".vpn-grid-set-filter")
    assert popup.is_displayed()
    assert "(全选)" in popup.text
    assert "有效" in popup.text
    assert "即将到期" in popup.text

    search = popup.find_element(By.CSS_SELECTOR, 'input[type="search"]')
    search.send_keys("即将")
    screen.wait(0.1)

    assert "即将到期" in popup.text
    assert "有效" not in popup.text


def test_certificate_cn_multi_text_filter_accepts_multiple_tags(
    screen: Screen,
) -> None:
    """自由文本列可连续输入多个标签，仅在点击“应用”后过滤。"""

    screen.selenium.set_window_size(1280, 900)
    screen.open("/certs")
    screen.should_contain("证书管理")
    screen.wait(0.4)

    header = screen.selenium.find_element(
        By.CSS_SELECTOR,
        '.ag-header-cell[col-id="common_name"]',
    )
    filter_button = header.find_element(
        By.CSS_SELECTOR,
        ".ag-header-cell-filter-button",
    )
    screen.selenium.execute_script("arguments[0].click()", filter_button)
    screen.wait(0.2)

    popup = screen.selenium.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-multi-text-filter",
    )
    assert popup.is_displayed()
    mode = popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-multi-text-filter__mode",
    )
    assert mode.get_attribute("value") == "containsAny"

    field = popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-multi-text-filter__input-wrap > input",
    )
    field.send_keys("alice")
    field.send_keys(Keys.ENTER)
    field.send_keys("charlie")
    field.send_keys(Keys.ENTER)

    tags = popup.find_elements(
        By.CSS_SELECTOR,
        ".vpn-grid-multi-text-filter__tag-text",
    )
    assert [tag.text for tag in tags] == ["alice", "charlie"]

    # Enter 只提交标签草稿，不应立即刷新/过滤 Grid。
    before_apply = [
        cell.text.strip()
        for cell in screen.selenium.find_elements(
            By.CSS_SELECTOR,
            '.ag-center-cols-container .ag-row [col-id="common_name"], '
            '.ag-pinned-left-cols-container .ag-row [col-id="common_name"]',
        )
        if cell.is_displayed() and cell.text.strip()
    ]
    assert "bob" in before_apply

    apply_button = popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-filter-actions__button--primary",
    )
    screen.selenium.execute_script("arguments[0].click()", apply_button)

    def visible_names(_driver):
        return [
            cell.text.strip()
            for cell in screen.selenium.find_elements(
                By.CSS_SELECTOR,
                '.ag-center-cols-container .ag-row [col-id="common_name"], '
                '.ag-pinned-left-cols-container .ag-row [col-id="common_name"]',
            )
            if cell.is_displayed() and cell.text.strip()
        ]

    names = WebDriverWait(screen.selenium, 5).until(
        lambda driver: (
            values
            if (values := visible_names(driver))
            and "bob" not in values
            else False
        )
    )
    assert "alice" in names
    assert "bob" not in names



def test_user_empty_result_preserves_applied_set_filter(screen: Screen) -> None:
    """服务端筛选返回空表后，已应用的 Set Filter 仍保持原选择。"""

    screen.selenium.set_window_size(1280, 900)
    screen.open("/users")
    screen.should_contain("用户管理")
    screen.wait(0.5)

    def open_filter(field: str, popup_selector: str):
        header = screen.selenium.find_element(
            By.CSS_SELECTOR,
            f'.ag-header-cell[col-id="{field}"]',
        )
        button = header.find_element(By.CSS_SELECTOR, ".ag-header-cell-filter-button")
        screen.selenium.execute_script("arguments[0].click()", button)
        screen.wait(0.2)
        popups = screen.selenium.find_elements(By.CSS_SELECTOR, popup_selector)
        visible = [popup for popup in popups if popup.is_displayed()]
        assert visible, f"missing visible filter popup for {field}"
        return visible[-1]

    account_popup = open_filter("account_status", ".vpn-grid-set-filter")
    option_rows = account_popup.find_elements(
        By.CSS_SELECTOR,
        ".vpn-grid-set-filter__option",
    )
    enabled_row = next(row for row in option_rows if row.text.strip() == "启用")
    enabled_checkbox = enabled_row.find_element(By.CSS_SELECTOR, 'input[type="checkbox"]')
    if enabled_checkbox.is_selected():
        screen.selenium.execute_script("arguments[0].click()", enabled_checkbox)
    account_apply = account_popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-filter-actions__button--primary",
    )
    screen.selenium.execute_script("arguments[0].click()", account_apply)
    screen.wait(0.5)

    username_popup = open_filter("username", ".vpn-grid-multi-text-filter")
    field = username_popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-multi-text-filter__input-wrap > input",
    )
    field.send_keys("__definitely_no_such_user__")
    field.send_keys(Keys.ENTER)
    username_apply = username_popup.find_element(
        By.CSS_SELECTOR,
        ".vpn-grid-filter-actions__button--primary",
    )
    screen.selenium.execute_script("arguments[0].click()", username_apply)

    WebDriverWait(screen.selenium, 5).until(
        lambda _driver: len(
            screen.selenium.find_elements(
                By.CSS_SELECTOR,
                ".ag-center-cols-container .ag-row:not(.ag-row-pinned)",
            )
        ) == 0
    )

    account_popup = open_filter("account_status", ".vpn-grid-set-filter")
    selected = {}
    for row in account_popup.find_elements(
        By.CSS_SELECTOR,
        ".vpn-grid-set-filter__option",
    ):
        label = row.text.strip()
        if label in {"启用", "停用"}:
            checkbox = row.find_element(By.CSS_SELECTOR, 'input[type="checkbox"]')
            selected[label] = checkbox.is_selected()

    assert selected == {"启用": False, "停用": True}

def test_dashboard_echarts_renders_in_real_browser(screen: Screen) -> None:
    screen.selenium.set_window_size(1440, 900)
    screen.open("/")
    screen.should_contain("服务健康度")
    screen.should_contain("最近 5 分钟流量")
    canvas_count = screen.selenium.execute_script(
        "return document.querySelectorAll('canvas').length"
    )
    assert int(canvas_count) >= 2

    v2_cards = screen.selenium.execute_script(
        "return document.querySelectorAll('.vpn-metric-card--v2').length"
    )
    spotlight_hosts = screen.selenium.execute_script(
        "return document.querySelectorAll('.vpn-v2-spotlight-host').length"
    )
    assert int(v2_cards) == 3
    assert int(spotlight_hosts) == 3



def test_firewall_priority_drag_reorders_and_saves_in_chrome(
    screen: Screen,
) -> None:
    """真实 Chrome 拖动后必须将目标索引传回服务端并保存。"""

    screen.selenium.set_window_size(1440, 900)
    screen.open("/firewall")
    screen.wait(0.5)

    def center_rule_ids():
        return screen.selenium.execute_script(
            """
            return Array.from(document.querySelectorAll(
              ".firewall-center-panel .ag-center-cols-container .ag-row:not(.ag-row-pinned)"
            ))
              .map((row) => row.getAttribute("row-id") || "")
              .filter((row_id) => row_id.startsWith("rule-"));
            """
        )

    WebDriverWait(screen.selenium, 5).until(lambda _driver: len(center_rule_ids()) >= 2)
    before = center_rule_ids()
    assert before[:2] == ["rule-001", "rule-002"], before
    duplicate_counts = screen.selenium.execute_script(
        """
        return {
          gridSummaries: document.querySelectorAll('.firewall-center-panel .vpn-data-grid__summary').length,
          footerCounts: document.querySelectorAll('.firewall-center-panel .firewall-footer-count').length,
          footerHints: document.querySelectorAll('.firewall-center-panel .firewall-footer-hint').length,
        };
        """
    )
    assert duplicate_counts == {
        "gridSummaries": 0,
        "footerCounts": 0,
        "footerHints": 0,
    }, duplicate_counts

    _click_aria_button(screen, "调整优先级")
    screen.wait(0.5)

    handle = screen.selenium.find_element(
        By.CSS_SELECTOR,
        '.firewall-center-panel .ag-row[row-index="0"] .ag-row-drag',
    )
    target = screen.selenium.find_element(
        By.CSS_SELECTOR,
        '.firewall-center-panel .ag-row[row-index="1"] .ag-cell[col-id="priority"]',
    )
    assert handle.is_displayed()

    actions = ActionChains(screen.selenium)
    actions.move_to_element(handle).click_and_hold(handle)
    actions.pause(0.2).move_to_element(target).pause(0.2).release().perform()
    screen.wait(0.3)
    WebDriverWait(screen.selenium, 5).until(
        lambda _driver: center_rule_ids()[:2] == ["rule-002", "rule-001"]
    )
    assert center_rule_ids()[:2] == ["rule-002", "rule-001"], "drag did not change visible row order"

    _click_aria_button(screen, "保存排序")

    WebDriverWait(screen.selenium, 5).until(
        lambda _driver: center_rule_ids()[:2] == ["rule-002", "rule-001"]
    )
    assert center_rule_ids()[:2] == ["rule-002", "rule-001"]



def test_init_wizard_uses_v2_palette_and_keeps_setup_steps(
    screen: Screen,
) -> None:
    """初始化向导使用共享 V2 品牌与 Surface 令牌，步骤流程正常渲染。"""

    screen.selenium.set_window_size(1440, 900)
    screen.open("/init")
    screen.should_contain("安全接入平台初始化")

    appearance = screen.selenium.execute_script(
        """
        const root = getComputedStyle(document.documentElement);
        const panel = document.querySelector('.page-shell--setup .setup-panel');
        return {
          brandToken: root.getPropertyValue('--vpn-color-brand').trim(),
          panelToken: root.getPropertyValue('--vpn-panel').trim(),
          panelBackground: panel ? getComputedStyle(panel).backgroundColor : "",
          stepCount: document.querySelectorAll('.page-shell--setup .step-chip').length,
        };
        """
    )
    assert appearance["brandToken"] == "#6ea8ff", appearance
    assert appearance["panelToken"] == "#10151e", appearance
    assert appearance["panelBackground"] == "rgb(16, 21, 30)", appearance
    assert int(appearance["stepCount"]) >= 1, appearance

def test_high_value_dialogs_tabs_and_more_menus_are_reachable(
    screen: Screen,
) -> None:
    screen.selenium.set_window_size(1280, 900)

    screen.open("/users")
    _click_aria_button(screen, "新建用户")
    screen.should_contain("创建数量")
    screen.should_contain("所属组")

    screen.open("/peers")
    screen.click("新建对端")
    screen.should_contain("新建对端站点")
    screen.should_contain("SSH 认证")

    screen.open("/firewall")
    screen.wait(0.3)
    selection_counts = screen.selenium.execute_script(
        """
        return Array.from(
          document.querySelectorAll(
            ".firewall-center-panel .ag-row:not(.ag-row-pinned)"
          )
        )
          .filter((row) => row.querySelector('.ag-cell[col-id="id"]')?.textContent.trim())
          .map((row) => row.querySelectorAll('input.ag-checkbox-input[type="checkbox"]').length);
        """
    )
    assert all(count == 1 for count in selection_counts), selection_counts
    for label in (
        "新建规则",
        "导入",
        "导出",
        "批量启用",
        "批量停用",
        "批量删除",
    ):
        button = screen.selenium.find_element(
            By.CSS_SELECTOR,
            f'button[aria-label="{label}"]',
        )
        assert button.is_displayed(), label
    screen.click("对端远端")
    screen.should_contain("从对端拉取")

    screen.open("/certs")
    screen.click("高级操作")
    screen.should_contain("更新 CRL")
    screen.should_contain("重建 CA")

    screen.open("/services")
    screen.click("对端实例")
    screen.should_contain("对端实例")

    screen.open("/settings")
    settings_geometry = screen.selenium.execute_script(
        """
        const page = document.querySelector(".settings-page--v2");
        const section = document.querySelector(".settings-page--v2 .vpn-form-section");
        const actions = Array.from(
          document.querySelectorAll(
            ".settings-page--v2 .vpn-action:not(.vpn-action--icon-only)"
          )
        ).filter((button) => {
          const style = getComputedStyle(button);
          return style.display !== "none" && style.visibility !== "hidden";
        });
        const pageWidth = page?.getBoundingClientRect().width ?? 0;
        const sectionWidth = section?.getBoundingClientRect().width ?? 0;
        const radii = actions.map((button) =>
          Number.parseFloat(getComputedStyle(button).borderTopLeftRadius) || 0
        );
        return { pageWidth, sectionWidth, radii };
        """
    )
    assert settings_geometry["pageWidth"] > 0, settings_geometry
    assert settings_geometry["sectionWidth"] >= settings_geometry["pageWidth"] * 0.9, settings_geometry
    assert settings_geometry["radii"], settings_geometry
    assert min(settings_geometry["radii"]) >= 9.5, settings_geometry

    for tab, expected in (
        ("服务端", "服务端连接配置"),
        ("设备绑定", "设备绑定策略"),
        ("SSH", "全局默认私钥"),
        ("下载配置", "GitHub 下载代理"),
        ("通知", "通知推送"),
    ):
        _click_q_tab(screen, tab)
        screen.should_contain(expected)

    screen.open("/init")
    screen.click("指定已安装路径")
    screen.should_contain("校验自定义执行路径")
    screen.click("返回上一步")
    screen.should_contain("自动安装 OpenVPN")

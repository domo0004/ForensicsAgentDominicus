"""Dark desktop case views and supported local chat actions."""

import re
import tkinter as tk
from tkinter import ttk

from forensic_inventory import SECTIONS as INVENTORY_SECTIONS


BG = '#090C13'
PANEL = '#151C2A'
INPUT = '#101725'
LINE = '#2C3851'
TEXT = '#E7ECF3'
MUTED = '#AAB8CC'
ACCENT = '#65ABFF'
RED = '#FF6475'
AMBER = '#F4BE77'
BLUE = '#5B99EF'
PAGE_SIZE = 150

VIEW_NAMES = {
    'detections': 'Detections', 'accounts': 'Accounts', 'indicators': 'Malicious IOCs', 'observed_iocs': 'Observed IOCs',
    'attack': 'ATT&CK', 'timeline': 'Evidence timeline', 'events_timeline': 'Events Timeline', 'lateral': 'Lateral movement',
    'exfiltration': 'Data exfiltration',
    'inventory': 'Inventory', 'records': 'Records', 'profile': 'Investigation Profile',
}
VIEW_ALIASES = {
    'detections': 'detections', 'findings': 'detections', 'security detections': 'detections',
    'users': 'accounts', 'usernames': 'accounts', 'user names': 'accounts', 'accounts': 'accounts',
    'iocs': 'observed_iocs', 'observed iocs': 'observed_iocs', 'observed indicators': 'observed_iocs',
    'ioc list': 'indicators', 'malicious iocs': 'indicators', 'malicious indicators': 'indicators',
    'indicators': 'indicators', 'mitre': 'attack', 'mitre techniques': 'attack', 'att&ck': 'attack', 'techniques': 'attack',
    'timeline': 'timeline', 'evidence timeline': 'timeline',
    'events timeline': 'events_timeline', 'event timeline': 'events_timeline', 'activity timeline': 'events_timeline',
    'lateral movement': 'lateral', 'lateral movement findings': 'lateral',
    'data exfiltration': 'exfiltration', 'exfiltration': 'exfiltration',
    'inventory': 'inventory', 'host inventory': 'inventory', 'records': 'records', 'reviewed records': 'records',
    'network activity': 'inventory_network', 'network inventory': 'inventory_network',
    'profile': 'profile', 'investigation profile': 'profile', 'investigation coverage': 'profile',
    'coverage': 'profile', 'evidence hosts': 'profile',
}
ACTION_VIEW = re.compile(r'(?:show|open|view|list|filter)\s+(?:me\s+)?(?:the\s+)?(.+?)(?:\s+(?:for|by)\s+(.+))?$', re.IGNORECASE)


def chat_action(question):
    """Recognize local case operations explicitly requested by the responder."""
    text = re.sub(r'^(?:please\s+)?(?:(?:can|could|would) you\s+)?(?:please\s+)?', '', question.strip(), flags=re.IGNORECASE)
    text = text.rstrip('?!.').strip()
    normalized = ' '.join(text.casefold().split())
    if normalized in {'rescan', 'run the scan again', 'scan again', 'run scan again'}:
        return 'rescan', ''
    if normalized in {'parallel host scan', 'run parallel host scan', 'run parallel scan', 'scan host in parallel'}:
        return 'parallel', ''
    if re.fullmatch(r'(?:re-?scan|scan) (?:the )?windows(?: event)? logs(?: again)?', normalized):
        return 'windows', ''
    if re.fullmatch(r'(?:check|scan|collect) (?:the )?(?:host )?inventory', normalized):
        return 'inventory_scan', ''
    if re.fullmatch(r'(?:re-?scan|scan) (?:the )?(?:case )?evidence(?: again)?', normalized):
        return 'evidence', ''
    if normalized in {'scan for iocs', 'scan for indicators', 'scan records for iocs', 'scan logs for iocs'}:
        return 'ioc_review', ''
    if re.fullmatch(r'(?:export|save) (?:the )?(?:evidence )?timeline(?: csv)?', normalized):
        return 'export_timeline', ''
    if normalized in {'export findings', 'save findings', 'export the findings', 'save the findings'}:
        return 'export_findings', ''
    if normalized in {'open exports', 'open the exports', 'open export folder', 'open the export folder'}:
        return 'exports', ''
    match = ACTION_VIEW.fullmatch(text)
    if match:
        group = ' '.join(match[1].casefold().split())
        view = VIEW_ALIASES.get(group)
        if view:
            return view, (match[2] or '').strip(' "\'')
    return None


def style_dashboard(root):
    root.configure(background=BG)
    style = ttk.Style(root)
    if 'clam' in style.theme_names():
        style.theme_use('clam')
    style.configure('.', font=('Segoe UI', 10), background=BG, foreground=TEXT)
    style.configure('TFrame', background=BG)
    style.configure('Panel.TFrame', background=PANEL)
    style.configure('BrandBlue.TFrame', background='#287DDD')
    style.configure('BrandRed.TFrame', background='#E63C50')
    style.configure('TLabel', background=BG, foreground=TEXT)
    style.configure('Title.TLabel', background=BG, foreground=TEXT, font=('Segoe UI', 25, 'bold'))
    style.configure('Section.TLabel', background=PANEL, foreground=TEXT, font=('Segoe UI', 11, 'bold'))
    style.configure('Muted.TLabel', background=PANEL, foreground=MUTED, font=('Segoe UI', 9))
    style.configure('Status.TLabel', background=BG, foreground=MUTED, font=('Segoe UI', 9))
    style.configure('Metric.TLabel', background=PANEL, foreground=ACCENT, font=('Consolas', 21, 'bold'))
    style.configure('EvidenceFlag.TLabel', background=BG, foreground=RED, font=('Segoe UI', 10, 'bold'))
    style.configure('TButton', padding=(9, 6), background=PANEL, foreground=TEXT, bordercolor=LINE,
                    lightcolor=LINE, darkcolor=LINE, focuscolor=ACCENT, focusthickness=1)
    style.map('TButton', background=[('active', '#22354B'), ('disabled', BG)],
              foreground=[('disabled', '#6C8298')])
    style.configure('Accent.TButton', background=ACCENT, foreground=BG, bordercolor=ACCENT,
                    lightcolor=ACCENT, darkcolor=ACCENT, font=('Segoe UI', 10, 'bold'))
    style.map('Accent.TButton', background=[('disabled', '#24324A'), ('active', '#9BC8FF')],
              foreground=[('disabled', MUTED), ('active', BG)])
    style.configure('TEntry', fieldbackground=INPUT, foreground=TEXT, insertcolor=ACCENT,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, padding=6)
    style.map('TEntry', fieldbackground=[('disabled', PANEL)], foreground=[('disabled', MUTED)])
    style.configure('TNotebook', background=BG, bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, padding=0)
    style.configure('TNotebook.Tab', padding=(10, 7), background=INPUT, foreground=MUTED,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
    style.map('TNotebook.Tab', background=[('selected', '#1D304F')], foreground=[('selected', ACCENT)],
              lightcolor=[('selected', LINE)], bordercolor=[('selected', LINE)])
    style.configure('Treeview', background=INPUT, fieldbackground=INPUT, foreground=TEXT, rowheight=29,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
    style.map('Treeview', background=[('selected', '#22436B')], foreground=[('selected', TEXT)])
    style.configure('Treeview.Heading', background=PANEL, foreground=MUTED, relief='flat', font=('Segoe UI', 9, 'bold'))
    style.map('Treeview.Heading', background=[('active', PANEL)])
    for name in ('Vertical.TScrollbar', 'Horizontal.TScrollbar'):
        style.configure(name, background=LINE, troughcolor=INPUT, bordercolor=INPUT,
                        darkcolor=LINE, lightcolor=LINE, arrowcolor=MUTED, gripcount=0)
        style.map(name, background=[('disabled', INPUT), ('active', '#39516A')],
                  arrowcolor=[('disabled', '#41556B')], lightcolor=[('disabled', INPUT)],
                  darkcolor=[('disabled', INPUT)])
    style.configure('Horizontal.TProgressbar', background=ACCENT, troughcolor=PANEL, bordercolor=LINE,
                    lightcolor=ACCENT, darkcolor=ACCENT, thickness=6)


def dark_text(widget):
    widget.configure(background=INPUT, foreground=TEXT, insertbackground=ACCENT,
                     selectbackground='#22436B', selectforeground=TEXT,
                     relief='flat', borderwidth=0, highlightthickness=0)


class EvidenceTable(ttk.Frame):
    def __init__(self, parent, headers, detail_for, *, chart=None, open_reference=None, fetch_page=None,
                 drill_down=None, drill_label='Drill down…'):
        super().__init__(parent, style='Panel.TFrame', padding=10)
        self.detail_for = detail_for
        self.fetch_page = fetch_page
        self._rows = []
        self._filtered = []
        self.preview_rows = []
        self.preview_filtered = []
        self.hidden_base = set()
        self.base_visible = []
        self.active_filter = ''
        self.chart_rows = None
        self.page = 0
        self.empty_message = 'No records in this view.'
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=3)
        self.rowconfigure(5, weight=1)

        filter_bar = ttk.Frame(self, style='Panel.TFrame')
        filter_bar.grid(row=0, column=0, sticky='ew', pady=(0, 8))
        ttk.Label(filter_bar, text='Filter rows', style='Muted.TLabel').pack(side='left', padx=(0, 8))
        self.query = tk.StringVar()
        entry = ttk.Entry(filter_bar, textvariable=self.query)
        entry.pack(side='left', fill='x', expand=True)
        entry.bind('<Return>', lambda _: self.filter(self.query.get()))
        ttk.Button(filter_bar, text='Apply', command=lambda: self.filter(self.query.get())).pack(side='left', padx=(7, 0))

        self.graphic = None
        if chart:
            from forensic_graphics import EvidenceGraphic
            self.graphic = EvidenceGraphic(self, chart, self.select_index, open_reference)
            self.graphic.grid(row=1, column=0, sticky='ew', pady=(0, 8))
            self.graphic.grid_remove()

        data_frame = ttk.Frame(self, style='Panel.TFrame')
        data_frame.grid(row=2, column=0, sticky='nsew')
        data_frame.rowconfigure(0, weight=1)
        data_frame.columnconfigure(0, weight=1)
        columns = tuple(str(index) for index in range(len(headers)))
        self.tree = ttk.Treeview(data_frame, columns=columns, show='headings', selectmode='browse', height=8)
        for index, (title, width) in enumerate(headers):
            self.tree.heading(columns[index], text=title, anchor='w')
            self.tree.column(columns[index], width=width, minwidth=min(46, width), stretch=index == len(headers) - 1)
        self.tree.tag_configure('high', foreground=RED)
        self.tree.tag_configure('medium', foreground=AMBER)
        self.tree.tag_configure('low', foreground=BLUE)
        self.tree.grid(row=0, column=0, sticky='nsew')
        vertical = ttk.Scrollbar(data_frame, orient='vertical', command=self.tree.yview)
        vertical.grid(row=0, column=1, sticky='ns')
        horizontal = ttk.Scrollbar(data_frame, orient='horizontal', command=self.tree.xview)
        horizontal.grid(row=1, column=0, sticky='ew')
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.tree.bind('<<TreeviewSelect>>', self.show_detail)

        navigation = ttk.Frame(self, style='Panel.TFrame')
        navigation.grid(row=3, column=0, sticky='ew', pady=8)
        self.count = ttk.Label(navigation, style='Muted.TLabel')
        self.count.pack(side='left')
        self.next = ttk.Button(navigation, text='Next', command=lambda: self.turn(1))
        self.next.pack(side='right')
        self.previous = ttk.Button(navigation, text='Previous', command=lambda: self.turn(-1))
        self.previous.pack(side='right', padx=(0, 5))
        self.drill_down = drill_down
        if drill_down is not None:
            self.drill_button = ttk.Button(navigation, text=drill_label, command=self.open_selected, state='disabled')
            self.drill_button.pack(side='left', padx=8)
            self.tree.bind('<Double-1>', self.open_selected)

        ttk.Label(self, text='Record details', style='Muted.TLabel').grid(row=4, column=0, sticky='w', pady=(2, 5))
        details = ttk.Frame(self, style='Panel.TFrame')
        details.grid(row=5, column=0, sticky='nsew')
        self.detail = tk.Text(details, height=6, width=1, wrap='word', padx=10, pady=8, font=('Consolas', 10), state='disabled')
        dark_text(self.detail)
        scroll = ttk.Scrollbar(details, orient='vertical', command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y')
        self.detail.pack(side='left', fill='both', expand=True)
        self.render_page()

    def load(self, rows, *, preserve_view=False):
        self._rows = rows
        self.preview_rows = []
        self.hidden_base = set()
        self.filter(self.query.get() if preserve_view else '', preserve_view=preserve_view)

    @property
    def rows(self):
        return self.preview_rows + [row for row in self._rows if id(row) not in self.hidden_base] if self.preview_rows else self._rows

    @property
    def filtered(self):
        return self.preview_filtered + self.base_visible if self.preview_filtered else self.base_visible

    @staticmethod
    def matching_rows(rows, text):
        return [row for row in rows if text in ' '.join(map(str, (*row[0], row[3]))).casefold()] if text else rows

    def preview(self, rows, *, hide=()):
        self.preview_rows = rows
        self.hidden_base = set(hide)
        self.apply_preview(self.active_filter)
        self.render_page(preserve_view=True)

    def apply_preview(self, text):
        self.preview_filtered = self.matching_rows(self.preview_rows, text)
        self.base_visible = ([row for row in self._filtered if id(row) not in self.hidden_base]
                             if self.hidden_base else self._filtered)
        if self.graphic is not None:
            chart_rows = self.preview_filtered or self.base_visible
            if chart_rows is not self.chart_rows:
                self.chart_rows = chart_rows
                if chart_rows:
                    self.graphic.grid()
                else:
                    self.graphic.grid_remove()
                self.graphic.load(chart_rows)

    def filter(self, value, *, preserve_view=False):
        self.query.set(value)
        if not preserve_view:
            self.page = 0
        if self.fetch_page is not None:
            return self.render_page(preserve_view=preserve_view)
        self.active_filter = value.casefold().strip()
        self._filtered = self.matching_rows(self._rows, self.active_filter)
        self.apply_preview(self.active_filter)
        self.render_page(preserve_view=preserve_view)
        return len(self.preview_filtered) + len(self.base_visible)

    def turn(self, offset):
        self.page += offset
        self.render_page()

    def render_page(self, *, preserve_view=False):
        selection = self.tree.selection()
        prior = None
        if preserve_view and selection:
            prior = next((row[0][:2] for index, row in self.rendered if str(index) == selection[0]), None)
        self.tree.delete(*self.tree.get_children())
        start = self.page * PAGE_SIZE
        if self.fetch_page is None:
            end = start + PAGE_SIZE
            previews = len(self.preview_filtered)
            count = previews + len(self.base_visible)
            shown = self.preview_filtered[start:end] + self.base_visible[max(0, start - previews):max(0, end - previews)]
        else:
            count, shown = self.fetch_page(self.query.get().strip(), start, PAGE_SIZE)
        if start >= count and self.page:
            self.page = max(0, (count - 1) // PAGE_SIZE)
            return self.render_page()
        self.visible = shown
        self.rendered = list(enumerate(shown, start))
        for index, (values, data, severity, _) in self.rendered:
            self.tree.insert('', 'end', iid=str(index), values=values, tags=(severity,))
            if prior is not None and prior == values[:2]:
                self.tree.selection_set(str(index))
                self.tree.focus(str(index))
        label = f'{start + 1:,}–{start + len(shown):,} of {count:,}' if shown else '0 records'
        self.count.configure(text=label)
        self.previous.configure(state='normal' if self.page else 'disabled')
        self.next.configure(state='normal' if start + len(shown) < count else 'disabled')
        if self.tree.selection():
            self.show_detail()
        elif shown:
            self.set_detail('Select a row to inspect its evidence.')
        else:
            self.set_detail('No records match the filter.' if self._rows or self.preview_rows or self.query.get() else self.empty_message)
        if self.drill_down is not None:
            self.drill_button.configure(state='normal' if self.tree.selection() else 'disabled')
        return count

    def select_index(self, index):
        if not 0 <= index < len(self.preview_filtered) + len(self.base_visible):
            return
        page = index // PAGE_SIZE
        if page != self.page:
            self.page = page
            self.render_page()
        row = str(index)
        self.tree.selection_set(row)
        self.tree.focus(row)
        self.tree.see(row)
        self.show_detail()

    def set_detail(self, value):
        self.detail.configure(state='normal')
        self.detail.delete('1.0', 'end')
        self.detail.insert('1.0', value)
        self.detail.configure(state='disabled')

    def selected_item(self):
        selection = self.tree.selection()
        if selection:
            offset = int(selection[0]) - self.page * PAGE_SIZE
            if 0 <= offset < len(self.visible):
                return self.visible[offset][1]
        return None

    def open_selected(self, event=None):
        if event is not None and not self.tree.identify_row(event.y):
            return
        if (item := self.selected_item()) is not None:
            self.drill_down(item)

    def show_detail(self, event=None):
        row = self.tree.selection()
        item = self.selected_item()
        if self.drill_down is not None:
            self.drill_button.configure(state='normal' if item is not None else 'disabled')
        if item is not None:
            self.set_detail(self.detail_for(item))
            if self.graphic is not None:
                self.graphic.select(int(row[0]))


class InventoryTabs(ttk.Frame):
    def __init__(self, parent, detail_for, open_record=None):
        super().__init__(parent, style='Panel.TFrame', padding=4)
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill='both', expand=True)
        self.tables = {}
        for section, (label, _, columns) in INVENTORY_SECTIONS.items():
            table = EvidenceTable(self.tabs, tuple((name, pixels) for _, name, pixels in columns), detail_for,
                                  drill_down=open_record if section == 'network_activity' else None)
            if section == 'network_activity' and open_record is not None:
                table.drill_button.configure(text='Open record')
            table.empty_message = 'No records in this inventory category. Check inventory or import a capture.'
            self.tables[section] = table
            self.tabs.add(table, text=label)

    def load(self, inventory):
        for section, (_, _, columns) in INVENTORY_SECTIONS.items():
            rows = inventory.get(section, ()) if inventory else ()
            self.tables[section].load([
                (tuple(item.get(key, '') for key, _, _ in columns), item, '',
                 ' '.join(str(value) for value in item.values() if value))
                for item in rows
            ])

    def filter(self, query):
        counts = [(table, table.filter(query)) for table in self.tables.values()]
        if query:
            current = self.tabs.select()
            if not any(str(table) == current and count for table, count in counts):
                first = next((table for table, count in counts if count), None)
                if first is not None:
                    self.tabs.select(first)
        return sum(count for _, count in counts)

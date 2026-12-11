"""Desktop view for event volume, scoped event records, and related findings."""

import tkinter as tk
from tkinter import ttk

from forensic_dashboard import EvidenceTable
from forensic_events import event_overview
from forensic_graphics import EventVolumeChart
from forensic_search import record_time


class EventsTimeline(EvidenceTable):
    def __init__(self, parent, index, describe, open_record, export_interval, explain_interval):
        headers = (('Timestamp', 195), ('Activity', 133), ('Event', 57), ('Description', 250),
                   ('Host', 115), ('Record', 90))
        super().__init__(parent, headers, describe, drill_down=lambda row: open_record(row['id']),
                         drill_label='Open record')
        self.index = index
        self.export_interval = export_interval
        self.explain_interval = explain_interval
        self.fetch_page = self.fetch_records
        self.version = None
        self.chart_key = self.overview_key = None
        self.clock_map = {}
        self.host_keys = [None]
        self.activity_keys = [None]
        self.selected_period = None
        self.earlier = self.later = None
        self.tree.configure(height=4)
        self.detail.configure(height=3)

        panel = ttk.Frame(self, style='Panel.TFrame')
        panel.grid(row=1, column=0, sticky='ew', pady=(0, 6))
        panel.columnconfigure(0, weight=1)
        filters = ttk.Frame(panel, style='Panel.TFrame')
        filters.grid(row=0, column=0, sticky='ew')
        filters.columnconfigure(0, weight=1)
        filters.columnconfigure(1, weight=1)
        self.host = self.combo(filters, ('All hosts',), 0, 13, self.change_facets)
        self.activity = self.combo(filters, ('All event types',), 1, 15, self.change_facets)
        self.granularity = self.combo(filters, ('By hour', 'By day'), 2, 9, self.change_clock)
        self.clock = self.combo(filters, ('Clock unavailable',), 3, 16, self.change_clock)

        self.chart = EventVolumeChart(panel, self.select_period)
        self.chart.grid(row=1, column=0, sticky='ew', pady=(4, 3))
        navigation = ttk.Frame(panel, style='Panel.TFrame')
        navigation.grid(row=2, column=0, sticky='ew')
        self.previous_window = ttk.Button(navigation, text='Earlier', width=6, command=lambda: self.move_window(False))
        self.next_window = ttk.Button(navigation, text='Later', width=5, command=lambda: self.move_window(True))
        self.clear = ttk.Button(navigation, text='Clear spike', width=9, command=self.clear_period)
        self.export = ttk.Button(navigation, text='Export spike…', command=self.save_interval)
        self.include_findings = tk.BooleanVar(self)
        self.context = ttk.Checkbutton(navigation, text='Include flagged events', variable=self.include_findings,
                                       command=lambda: self.filter(self.query.get()))
        for widget in (self.previous_window, self.next_window, self.clear, self.context):
            widget.pack(side='left', padx=(0, 3))
        self.export.pack(side='right')
        self.selected_label = tk.StringVar(self)
        self.overview = tk.StringVar(self, value='No reviewed log events match this view.')
        label = ttk.Label(panel, textvariable=self.selected_label, style='Muted.TLabel')
        label.grid(row=3, column=0, sticky='w')
        overview = ttk.Label(panel, textvariable=self.overview, style='Muted.TLabel', justify='left')
        overview.grid(row=4, column=0, sticky='ew')
        panel.bind('<Configure>', lambda event: overview.configure(wraplength=max(120, event.width - 5)))
        self.chart.redraw()
        self.update_interval_controls()
        self.update_window_controls()

    @staticmethod
    def combo(parent, values, column, width, callback):
        combo = ttk.Combobox(parent, values=values, state='readonly', width=width)
        combo.current(0)
        combo.grid(row=0, column=column, padx=(0, 4), sticky='ew')
        combo.bind('<<ComboboxSelected>>', callback)
        return combo

    def scope(self, *, interval=False):
        filters = {'host': self.host_keys[self.host.current()], 'activity': self.activity_keys[self.activity.current()]}
        if interval and self.selected_period:
            filters.update(period=self.selected_period, include_findings=self.include_findings.get())
        return filters

    def set_facets(self, combo, keys, values, default):
        current = keys[combo.current()]
        labels, replacements = zip((default, None), *values)
        keys[:] = replacements
        combo.configure(values=labels)
        combo.current(keys.index(current) if current in keys else 0)

    def refresh(self, version):
        if self.version != version:
            self.version = version
            hosts, activities = self.index.event_timeline_facets()
            self.set_facets(self.host, self.host_keys, [(row['label'] or 'Unknown host', row['host_key']) for row in hosts],
                            'All hosts')
            self.set_facets(self.activity, self.activity_keys, [(kind, kind) for kind in activities], 'All event types')
        return self.filter(self.query.get(), preserve_view=True)

    def filter(self, query, *, preserve_view=False):
        key = (self.version, query, *self.scope().values())
        if self.chart_key != key:
            if self.chart_key is not None and key[1:] != self.chart_key[1:]:
                self.reset_interval()
            self.chart_key = key
            previous = self.clock.get()
            self.clock_map = self.index.event_timeline_clocks(query, **self.scope())
            self.clock.configure(values=tuple(self.clock_map) or ('Clock unavailable',))
            self.clock.set(previous if previous in self.clock_map else self.clock['values'][0])
            if self.selected_period and self.selected_period.clock != self.clock_map.get(self.clock.get()):
                self.reset_interval()
            self.load_chart(query)
        return super().filter(query, preserve_view=preserve_view)

    def fetch_records(self, query, start, limit):
        filters = self.scope(interval=True)
        count, rows = self.index.event_timeline_page(query, start, limit, **filters)
        key = (self.version, query, *filters.items())
        if self.overview_key != key:
            self.overview_key = key
            self.overview.set(event_overview(*self.index.event_timeline_overview(query, **filters)))
            self.update_interval_controls(count)
        return count, [((record_time(row) or 'Time unavailable', row['event_activity'], row['event_id'],
                         row['event_summary'], row['host'], f"E{row['id']:06d}"), row,
                        {1: 'medium', 2: 'high'}.get(row['review'], ''), '') for row in rows]

    def change_facets(self, _):
        self.filter(self.query.get())

    def change_clock(self, _):
        self.reset_interval()
        self.load_chart(self.query.get())
        self.filter(self.query.get())

    def reset_interval(self):
        was_selected = self.selected_period is not None
        self.selected_period = None
        self.include_findings.set(False)
        self.chart.select(None)
        if was_selected:
            self.explain_interval(None, None, None)

    def load_chart(self, query, anchor=None, forward=False):
        clock = self.clock_map.get(self.clock.get())
        hourly = self.granularity.current() == 0
        buckets, self.earlier, self.later = (self.index.event_timeline_buckets(
            query, clock, hourly, anchor=anchor, forward=forward, **self.scope()) if clock else ([], None, None))
        self.chart.load(buckets, self.clock.get(), hourly)
        self.update_window_controls()

    def update_window_controls(self):
        self.previous_window.configure(state='normal' if self.earlier else 'disabled')
        self.next_window.configure(state='normal' if self.later else 'disabled')

    def move_window(self, forward):
        if anchor := (self.later if forward else self.earlier):
            self.reset_interval()
            self.load_chart(self.query.get(), anchor, forward)
            self.filter(self.query.get())

    def update_interval_controls(self, count=0):
        active = bool(self.selected_period)
        self.clear.configure(state='normal' if active else 'disabled')
        self.context.configure(state='normal' if active else 'disabled')
        self.export.configure(state='normal' if active and count else 'disabled')
        if period := self.selected_period:
            start = period.start.strftime('%Y-%m-%d %H:%M')
            end = period.end.strftime('%H:%M' if period.start.date() == period.end.date() else '%Y-%m-%d %H:%M')
            self.selected_label.set(f'{start} to {end} · {self.clock.get()} · {count:,} records')
        else:
            self.selected_label.set('')

    def select_period(self, period):
        self.selected_period = period
        self.chart.select(period)
        if self.filter(self.query.get()) and (rows := self.tree.get_children()):
            self.tree.selection_set(rows[0])
            self.show_detail()
            self.explain_interval(self.query.get(), {**self.scope(), 'period': period}, self.clock.get())

    def clear_period(self):
        self.reset_interval()
        self.filter(self.query.get())

    def save_interval(self):
        if self.selected_period:
            self.export_interval(self.query.get(), self.scope(interval=True), self.clock.get())

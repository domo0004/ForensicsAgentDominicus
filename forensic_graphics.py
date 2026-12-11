"""Interactive evidence graphics for the desktop investigation views."""

import tkinter as tk
from collections import Counter
from datetime import datetime, timedelta

from forensic_dashboard import ACCENT, AMBER, BLUE, INPUT, LINE, MUTED, RED, TEXT
from forensic_exfiltration import format_bytes


PRIORITY = {'high': RED, 'medium': AMBER, 'low': BLUE, 'info': MUTED}
HEIGHT = 170


def short(value, length):
    value = str(value)
    return value if len(value) <= length else value[:max(1, length - 1)] + '…'


class EventVolumeChart(tk.Canvas):
    """Display a contiguous window of hourly or daily event counts."""

    def __init__(self, parent, on_select):
        super().__init__(parent, height=112, background=INPUT, highlightthickness=1, highlightbackground=LINE)
        self.on_select = on_select
        self.buckets = []
        self.bars = {}
        self.clock = ''
        self.hourly = True
        self.selected = None
        self.hint = None
        self.bind('<Configure>', lambda _: self.redraw())
        self.bind('<Button-1>', self.click)
        self.bind('<Motion>', self.hover)
        self.bind('<Leave>', lambda _: self.show_hint())

    def load(self, buckets, clock, hourly):
        self.buckets, self.clock, self.hourly = buckets, clock, hourly
        self.redraw()

    def select(self, period):
        self.selected = period
        self.redraw()

    def draw_label(self, x, y, text, *, anchor='w', color=MUTED, size=8):
        return self.create_text(x, y, text=text, anchor=anchor, fill=color, font=('Segoe UI', size))

    def redraw(self):
        self.delete('all')
        self.bars.clear()
        self.hint = None
        width = max(220, self.winfo_width())
        if not self.buckets:
            self.draw_label(width / 2, 52, 'No timestamped events match these filters.', anchor='center', size=9)
            return
        maximum = max(count for _, count in self.buckets)
        left, right, baseline = 44, width - 18, 76
        self.create_line(left, baseline, right, baseline, fill=LINE)
        self.create_line(left, 20, right, 20, fill=LINE)
        self.draw_label(left - 5, 20, f'{maximum:,}', anchor='e')
        self.draw_label(left - 5, baseline, '0', anchor='e')
        step = (right - left) / len(self.buckets)
        for index, (period, count) in enumerate(self.buckets):
            if count:
                x = left + index * step
                height = max(2, 56 * count / maximum)
                bar = self.create_rectangle(x + step * .13, baseline - height, x + step * .87, baseline,
                                            fill=ACCENT if period == self.selected else BLUE, outline='')
                self.bars[bar] = (period, count)
        first, last = self.buckets[0][0].start, self.buckets[-1][0].start
        date_format = '%d %b %H:%M' if self.hourly else '%d %b %Y'
        self.draw_label(left, 88, first.strftime(date_format))
        self.draw_label(right, 88, last.strftime(date_format), anchor='e')
        self.hint = self.draw_label(12, 103, '')
        self.show_hint()

    def hit(self, event):
        return next((self.bars[item] for item in reversed(self.find_overlapping(event.x, event.y, event.x, event.y))
                     if item in self.bars), None)

    def click(self, event):
        if match := self.hit(event):
            self.on_select(match[0])

    def hover(self, event):
        self.show_hint(self.hit(event))

    def show_hint(self, match=None):
        self.configure(cursor='hand2' if match else '')
        if self.hint is not None:
            hint = 'Select a bar to inspect its events.'
            if match:
                period, count = match
                stamp = period.start.strftime('%d %b %Y %H:%M' if self.hourly else '%d %b %Y')
                hint = f"{stamp} · {self.clock} · {count:,} {'event' if count == 1 else 'events'}"
            self.itemconfigure(self.hint, text=short(hint, max(28, (self.winfo_width() - 24) // 5)))


class EvidenceGraphic(tk.Canvas):
    def __init__(self, parent, view, select_record, open_reference):
        super().__init__(parent, height=HEIGHT, background=INPUT, highlightthickness=1, highlightbackground=LINE)
        self.view = view
        self.select_record = select_record
        self.open_reference = open_reference
        self.rows = []
        self.picks = {}
        self.selected = 0
        self.default_hint = ''
        self.hint = None
        self.bind('<Configure>', lambda _: self.redraw())
        self.bind('<Button-1>', self.click)
        self.bind('<Motion>', self.hover)
        self.bind('<Leave>', self.hover)

    def load(self, rows):
        self.rows, self.selected = rows, 0
        self.redraw()

    def select(self, index):
        if self.view == 'lateral' and self.selected != index:
            self.selected = index
            self.redraw()

    def label(self, x, y, text, *, anchor='w', color=TEXT, weight='normal', size=9, tag=''):
        return self.create_text(x, y, text=text, anchor=anchor, fill=color,
                                font=('Segoe UI', size, weight), tags=(tag,) if tag else ())

    def heading(self, width, title, hint):
        self.label(13, 17, title, color=ACCENT, weight='bold', size=10)
        self.default_hint = hint
        self.hint = self.label(13, HEIGHT - 12, hint, color=MUTED, size=8, tag='hint')
        self.create_line(13, 32, width - 13, 32, fill=LINE)

    def pick(self, index, hint, *, reference=None):
        tag = f'evidence-{len(self.picks)}'
        indices = index if isinstance(index, list) else [index]
        self.picks[tag] = (indices, hint, reference, 0)
        return tag

    def active_pick(self, event):
        for item in reversed(self.find_overlapping(event.x, event.y, event.x, event.y)):
            for tag in self.gettags(item):
                if tag in self.picks:
                    return tag
        return ''

    def click(self, event):
        tag = self.active_pick(event)
        if tag:
            indices, hint, reference, offset = self.picks[tag]
            if reference is not None and self.open_reference is not None:
                self.open_reference(reference)
            else:
                self.picks[tag] = (indices, hint, None, (offset + 1) % len(indices))
                self.select_record(indices[offset])

    def hover(self, event):
        tag = self.active_pick(event)
        self.configure(cursor='hand2' if tag else '')
        if self.hint is not None:
            text = self.picks[tag][1] if tag else self.default_hint
            self.itemconfigure(self.hint, text=short(text, max(24, (self.winfo_width() - 22) // 6)))

    def redraw(self):
        self.delete('all')
        self.picks.clear()
        self.hint = None
        if not self.rows:
            return
        width = max(320, self.winfo_width())
        if self.view == 'timeline':
            self.draw_timeline(width)
        elif self.view == 'lateral':
            self.draw_lateral(width)
        else:
            self.draw_transfers(width)

    def draw_timeline(self, width):
        dated, undated = [], []
        for index, (_, item, severity, _) in enumerate(self.rows):
            if timestamp := item['timestamp_utc']:
                dated.append((datetime.fromisoformat(timestamp), index, severity))
            else:
                undated.append(index)
        self.heading(width, 'Evidence over time · UTC', 'Select a bar to inspect records in that interval.')
        if undated:
            tag = self.pick(undated, 'Undated records. Select to inspect.')
            self.label(width - 13, 17, f'{len(undated):,} undated', anchor='e', color=MUTED, tag=tag)
        if not dated:
            self.label(16, 82, 'Evidence timestamps are unavailable.', color=MUTED)
            return

        start, end = min(item[0] for item in dated), max(item[0] for item in dated)
        span = (end - start).total_seconds()
        count = min(18, max(6, width // 31), len(dated)) if span else 1
        buckets = [[] for _ in range(count)]
        for stamp, index, severity in dated:
            slot = min(count - 1, int((stamp - start).total_seconds() * count / span)) if span else 0
            buckets[slot].append((index, severity))
        maximum = max(map(len, buckets))
        left, right, baseline = 36, width - 22, 124
        self.create_line(left, baseline, right, baseline, fill=LINE)
        self.label(left - 5, 49, f'{maximum:,}', anchor='e', color=MUTED, size=8)
        self.label(left - 5, baseline, '0', anchor='e', color=MUTED, size=8)
        step = (right - left) / count
        for slot, group in enumerate(buckets):
            if not group:
                continue
            totals = Counter(severity for _, severity in group)
            interval = start + timedelta(seconds=span * slot / count)
            tag = self.pick([index for index, _ in group], f'{interval:%d %b %H:%M:%S} UTC · {len(group):,} records')
            center = left + step * (slot + 0.5)
            half = min(25, step * 0.37)
            y = baseline
            for severity in ('info', 'low', 'medium', 'high'):
                if totals[severity]:
                    next_y = y - 74 * totals[severity] / maximum
                    self.create_rectangle(center - half, next_y, center + half, y, fill=PRIORITY[severity],
                                          outline='', tags=(tag,))
                    y = next_y
        axis_format = '%d %b %H:%M:%S' if span < 3600 else '%d %b %H:%M'
        self.label(left, 138, start.strftime(axis_format), color=MUTED, size=8)
        if start != end:
            self.label(right, 138, end.strftime(axis_format), anchor='e', color=MUTED, size=8)
        for index, (name, color) in enumerate((('High', RED), ('Medium', AMBER), ('Low', BLUE), ('Info', MUTED))):
            self.label(left + 8 + index * 62, 40, name, color=color, size=8)

    def draw_lateral(self, width):
        _, item, severity, _ = self.rows[self.selected]
        details = item['details']
        destinations = details['destination_hosts']
        shown = destinations[:4]
        total = details.get('destination_count', len(destinations))
        self.heading(width, 'Remote logon routes', 'Select a source or destination to inspect a cited event.')
        self.label(width - 13, 17, f"{item['id']} · {total:,} destination{'s' if total != 1 else ''}",
                   anchor='e', color=PRIORITY.get(severity, MUTED))
        right = max(184, int(width * 0.56))
        self.label(15, 44, 'Source IP', color=MUTED, size=8)
        self.label(right, 44, 'Destination hosts', color=MUTED, size=8)
        self.label(15, 144, short(details['account'], (right - 20) // 6), color=MUTED, size=8)
        source = details['source_ip']
        tag = self.pick(self.selected, source, reference=item['evidence'][0])
        self.create_rectangle(14, 75, right - 48, 102, fill='#1B2C3F', outline=LINE, tags=(tag,))
        self.label(23, 89, short(source, (right - 73) // 6), weight='bold', tag=tag)
        for index, destination in enumerate(shown):
            y = 61 + index * 21
            reference = next((ref for ref in reversed(item['evidence']) if ref['host'] == destination), item['evidence'][-1])
            tag = self.pick(self.selected, destination, reference=reference)
            self.create_line(right - 47, 88, right - 7, y, fill=PRIORITY.get(severity, BLUE), width=2,
                             arrow='last', tags=(tag,))
            self.create_rectangle(right, y - 10, width - 13, y + 10, fill='#1B2C3F', outline=LINE, tags=(tag,))
            self.label(right + 8, y, short(destination, (width - right - 24) // 6), tag=tag)
        if total > len(shown):
            self.label(width - 14, 144, f'+{total - len(shown):,} destinations', anchor='e', color=MUTED, size=8)

    def draw_transfers(self, width):
        self.heading(width, 'Outbound bytes by finding', 'Select a bar to inspect the transfer and its cited records.')
        shown = sorted(enumerate(self.rows), key=lambda row: row[1][1]['details']['bytes_sent'], reverse=True)[:4]
        if len(self.rows) > len(shown):
            self.label(width - 13, 17, f'Top {len(shown)} of {len(self.rows):,}', anchor='e', color=MUTED)
        largest = shown[0][1][1]['details']['bytes_sent']
        left, right = max(150, int(width * 0.45)), width - 78
        for rank, (index, (_, item, severity, _)) in enumerate(shown):
            details = item['details']
            total = details['bytes_sent']
            route = f"{details['source_ip']} → {details['destination']}"
            tag = self.pick(index, f"{item['id']} · {route} · {format_bytes(total)}")
            y = 51 + rank * 28
            self.label(13, y, short(route, (left - 21) // 6), tag=tag)
            self.create_rectangle(left, y - 6, right, y + 6, fill=LINE, outline='', tags=(tag,))
            self.create_rectangle(left, y - 6, left + max(2, (right - left) * total / largest), y + 6,
                                  fill=PRIORITY.get(severity, BLUE), outline='', tags=(tag,))
            self.label(width - 12, y, format_bytes(total), anchor='e', color=MUTED, size=8, tag=tag)

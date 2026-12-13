//! A terminal screen: alacritty's emulator digests what the server sends, and the
//! result is drawn into a picture with a bundled monospace font (DejaVu Sans Mono),
//! pixel for pixel, the way the remote viewer shows its pictures.

use alacritty_terminal::event::{Event, EventListener, WindowSize};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point, Side};
use alacritty_terminal::selection::{Selection, SelectionType};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::color::Colors;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

static REGULAR: &[u8] = include_bytes!("../../res/fonts/DejaVuSansMono.ttf");
static BOLD: &[u8] = include_bytes!("../../res/fonts/DejaVuSansMono-Bold.ttf");

/// Lines kept above the screen for scrolling back.
const HISTORY: usize = 10_000;

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// What the emulator needs from outside: a way to answer the program (cursor
/// position reports and the like), and somewhere to leave the window title.
#[derive(Clone)]
pub struct Proxy {
    answer: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    title: Arc<Mutex<Option<String>>>,
    cells: Arc<Mutex<(u16, u16, u16, u16)>>,
}

impl Proxy {
    pub fn new(answer: tokio::sync::mpsc::UnboundedSender<Vec<u8>>) -> Proxy {
        Proxy { answer, title: Arc::default(), cells: Arc::default() }
    }
}

impl EventListener for Proxy {
    fn send_event(&self, e: Event) {
        match e {
            Event::PtyWrite(s) => {
                let _ = self.answer.send(s.into_bytes());
            }
            Event::Title(t) => *self.title.lock().unwrap() = Some(t),
            Event::ResetTitle => *self.title.lock().unwrap() = None,
            // OSC 52: a program may put text on the clipboard (never read it)
            Event::ClipboardStore(_, text) => {
                let _ = crate::platform::set_clipboard(&text);
            }
            Event::ColorRequest(i, f) => {
                let c = default_color(i);
                let _ = self.answer.send(f(Rgb { r: c[0], g: c[1], b: c[2] }).into_bytes());
            }
            Event::TextAreaSizeRequest(f) => {
                let (cols, rows, cw, ch) = *self.cells.lock().unwrap();
                let _ = self.answer.send(f(WindowSize { num_lines: rows, num_cols: cols, cell_width: cw, cell_height: ch }).into_bytes());
            }
            _ => {}
        }
    }
}

pub struct Screen {
    term: Term<Proxy>,
    parser: Processor,
    proxy: Proxy,
    cols: usize,
    rows: usize,
}

impl Screen {
    pub fn new(cols: usize, rows: usize, proxy: Proxy) -> Screen {
        let (cols, rows) = (cols.max(2), rows.max(1));
        let config = Config { scrolling_history: HISTORY, ..Default::default() };
        let term = Term::new(config, &Size { cols, rows }, proxy.clone());
        Screen { term, parser: Processor::new(), proxy, cols, rows }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.term, bytes);
    }

    pub fn size(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    pub fn resize(&mut self, cols: usize, rows: usize, cw: usize, ch: usize) -> bool {
        let (cols, rows) = (cols.max(2), rows.max(1));
        *self.proxy.cells.lock().unwrap() = (cols as u16, rows as u16, cw as u16, ch as u16);
        if (cols, rows) == (self.cols, self.rows) {
            return false;
        }
        self.cols = cols;
        self.rows = rows;
        self.term.resize(Size { cols, rows });
        true
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    #[cfg(test)]
    pub fn title(&self) -> Option<String> {
        self.proxy.title.lock().unwrap().clone()
    }

    /// Scroll back (positive) or forward through what scrolled off the top.
    pub fn scroll(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    #[cfg(test)]
    pub fn scrolled(&self) -> bool {
        self.term.grid().display_offset() > 0
    }

    fn point(&self, col: usize, row: usize) -> Point {
        let off = self.term.grid().display_offset() as i32;
        Point::new(Line(row.min(self.rows - 1) as i32 - off), Column(col.min(self.cols - 1)))
    }

    /// `word`: a double click selects the word under the pointer, `line` a triple one the line.
    pub fn select_start(&mut self, col: usize, row: usize, right_half: bool, word: bool, line: bool) {
        let ty = if line {
            SelectionType::Lines
        } else if word {
            SelectionType::Semantic
        } else {
            SelectionType::Simple
        };
        let side = if right_half { Side::Right } else { Side::Left };
        self.term.selection = Some(Selection::new(ty, self.point(col, row), side));
    }

    pub fn select_to(&mut self, col: usize, row: usize, right_half: bool) {
        let p = self.point(col, row);
        let side = if right_half { Side::Right } else { Side::Left };
        if let Some(s) = self.term.selection.as_mut() {
            s.update(p, side);
        }
    }

    pub fn select_clear(&mut self) {
        self.term.selection = None;
    }

    pub fn selection(&self) -> Option<String> {
        self.term.selection_to_string().filter(|s| !s.is_empty())
    }

    /// Everything on the screen and in the history, as text (tests, "copy all").
    #[cfg(test)]
    pub fn text(&self) -> String {
        let mut out = String::new();
        let mut last = i32::MIN;
        for c in self.term.grid().display_iter() {
            if c.point.line.0 != last {
                if last != i32::MIN {
                    let t = out.trim_end_matches(' ').len();
                    out.truncate(t);
                    out.push('\n');
                }
                last = c.point.line.0;
            }
            if !c.cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                out.push(c.cell.c);
            }
        }
        out.trim_end().to_string()
    }

    /// Draws the screen into `out` (RGBA): cols × cell width by rows × cell height.
    pub fn draw(&self, f: &Fonts, out: &mut Vec<u8>, focused: bool) -> (usize, usize) {
        let (cw, ch) = (f.cw, f.ch);
        let (w, h) = (self.cols * cw, self.rows * ch);
        out.resize(w * h * 4, 0);
        let c = self.term.renderable_content();
        let colors = c.colors;
        let back = rgb(colors, Color::Named(NamedColor::Background));
        for px in out.chunks_exact_mut(4) {
            px.copy_from_slice(&[back[0], back[1], back[2], 255]);
        }
        let off = c.display_offset as i32;
        let cursor = (c.cursor.shape != CursorShape::Hidden).then_some(c.cursor.point);
        // the library draws a hollow cursor unless told it has focus: focus is decided here instead
        let shape = match c.cursor.shape {
            CursorShape::HollowBlock => CursorShape::Block,
            other => other,
        };
        let sel = c.selection;
        for cell in c.display_iter {
            let row = cell.point.line.0 + off;
            if row < 0 || row as usize >= self.rows {
                continue;
            }
            let (row, col) = (row as usize, cell.point.column.0);
            let flags = cell.cell.flags;
            if flags.contains(Flags::WIDE_CHAR_SPACER) {
                continue;
            }
            let span = if flags.contains(Flags::WIDE_CHAR) { 2 } else { 1 };
            let mut fg_c = cell.cell.fg;
            // (bold text in one of the eight plain colours shows in its bright version)
            if flags.contains(Flags::BOLD) {
                if let Color::Named(n) = fg_c {
                    if (n as usize) < 8 {
                        fg_c = Color::Indexed(n as u8 + 8);
                    }
                }
            }
            let mut fg = rgb(colors, fg_c);
            let mut bg = rgb(colors, cell.cell.bg);
            if flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if flags.contains(Flags::DIM) {
                fg = mix(fg, bg, 0.45);
            }
            if sel.is_some_and(|s| s.contains(cell.point)) {
                bg = SELECTION;
            }
            let here = cursor == Some(cell.point);
            if here && focused && shape == CursorShape::Block {
                fg = bg;
                bg = CURSOR;
            }
            let (x, y) = (col * cw, row * ch);
            let cell_w = (span * cw).min(w - x);
            if bg != back {
                fill(out, w, x, y, cell_w, ch, bg);
            }
            let chr = cell.cell.c;
            if chr != ' ' && chr != '\0' && !flags.contains(Flags::HIDDEN) {
                f.draw(out, w, h, x, y, cell_w, chr, flags.contains(Flags::BOLD), fg);
            }
            if flags.intersects(Flags::ALL_UNDERLINES) {
                fill(out, w, x, y + f.base as usize + 1, cell_w, f.thick, fg);
            }
            if flags.contains(Flags::STRIKEOUT) {
                fill(out, w, x, y + ch / 2, cell_w, f.thick, fg);
            }
            if here {
                let t = f.thick.max(1) * 2;
                match shape {
                    CursorShape::Block if !focused => outline(out, w, x, y, cell_w, ch, CURSOR),
                    CursorShape::HollowBlock => outline(out, w, x, y, cell_w, ch, CURSOR),
                    CursorShape::Beam => fill(out, w, x, y, t.min(cell_w), ch, CURSOR),
                    CursorShape::Underline => fill(out, w, x, y + ch - t, cell_w, t, CURSOR),
                    _ => {}
                }
            }
        }
        (w, h)
    }
}

fn fill(out: &mut [u8], w: usize, x: usize, y: usize, cw: usize, ch: usize, c: [u8; 3]) {
    let h = out.len() / 4 / w.max(1);
    for yy in y..(y + ch).min(h) {
        let row = &mut out[(yy * w + x) * 4..(yy * w + (x + cw).min(w)) * 4];
        for px in row.chunks_exact_mut(4) {
            px[..3].copy_from_slice(&c);
        }
    }
}

fn outline(out: &mut [u8], w: usize, x: usize, y: usize, cw: usize, ch: usize, c: [u8; 3]) {
    fill(out, w, x, y, cw, 1, c);
    fill(out, w, x, y + ch - 1, cw, 1, c);
    fill(out, w, x, y, 1, ch, c);
    fill(out, w, x + cw - 1, y, 1, ch, c);
}

fn mix(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let m = |x: u8, y: u8| (x as f32 * (1.0 - t) + y as f32 * t).round() as u8;
    [m(a[0], b[0]), m(a[1], b[1]), m(a[2], b[2])]
}

// ------------------------------------------------------------------ colours

const SELECTION: [u8; 3] = [0x2f, 0x4f, 0x7a];
const CURSOR: [u8; 3] = [0x5e, 0xe6, 0xb0];
const FOREGROUND: [u8; 3] = [0xd8, 0xdc, 0xe4];
const BACKGROUND: [u8; 3] = [0x12, 0x15, 0x1c];
/// The sixteen colours programs choose from by number (a calm dark theme).
const ANSI: [[u8; 3]; 16] = [
    [0x1d, 0x21, 0x2a],
    [0xe8, 0x6b, 0x76],
    [0x8f, 0xcf, 0x7a],
    [0xe9, 0xc4, 0x6a],
    [0x5f, 0xa8, 0xf0],
    [0xc5, 0x86, 0xe0],
    [0x4f, 0xc1, 0xc9],
    [0xc9, 0xcd, 0xd6],
    [0x5f, 0x67, 0x77],
    [0xff, 0x85, 0x8f],
    [0xae, 0xe8, 0x96],
    [0xff, 0xda, 0x85],
    [0x86, 0xc1, 0xff],
    [0xde, 0xa5, 0xf5],
    [0x7b, 0xdf, 0xe6],
    [0xff, 0xff, 0xff],
];

fn default_color(i: usize) -> [u8; 3] {
    match i {
        0..=15 => ANSI[i],
        16..=231 => {
            let i = i - 16;
            let v = |n: usize| if n == 0 { 0 } else { (55 + 40 * n) as u8 };
            [v(i / 36), v(i / 6 % 6), v(i % 6)]
        }
        232..=255 => {
            let g = (8 + 10 * (i - 232)) as u8;
            [g, g, g]
        }
        256 => FOREGROUND,
        257 => BACKGROUND,
        258 => CURSOR,
        // dim versions of the eight colours, then bright and dim foreground
        259..=266 => mix(ANSI[i - 259], BACKGROUND, 0.35),
        267 => [0xff, 0xff, 0xff],
        268 => mix(FOREGROUND, BACKGROUND, 0.35),
        _ => FOREGROUND,
    }
}

fn rgb(colors: &Colors, c: Color) -> [u8; 3] {
    let i = match c {
        Color::Spec(Rgb { r, g, b }) => return [r, g, b],
        Color::Named(n) => n as usize,
        Color::Indexed(i) => i as usize,
    };
    // (a program may have changed a colour with OSC 4/10/11)
    match colors[i] {
        Some(Rgb { r, g, b }) => [r, g, b],
        None => default_color(i),
    }
}

// ------------------------------------------------------------------ the font

struct Glyph {
    w: usize,
    h: usize,
    /// from the cell's left edge / top edge to the bitmap's
    x: i32,
    y: i32,
    alpha: Vec<u8>,
}

pub struct Fonts {
    regular: fontdue::Font,
    bold: fontdue::Font,
    px: f32,
    pub cw: usize,
    pub ch: usize,
    base: i32,
    thick: usize,
    cache: Mutex<HashMap<(char, bool), Arc<Glyph>>>,
}

/// The font at `px` device pixels (shared: one per size).
pub fn fonts(px: f32) -> Arc<Fonts> {
    static ALL: OnceLock<Mutex<HashMap<u32, Arc<Fonts>>>> = OnceLock::new();
    let key = (px * 4.0).round() as u32;
    ALL.get_or_init(Default::default).lock().unwrap().entry(key).or_insert_with(|| Arc::new(Fonts::new(key as f32 / 4.0))).clone()
}

impl Fonts {
    fn new(px: f32) -> Fonts {
        let settings = || fontdue::FontSettings { scale: px, ..Default::default() };
        let regular = fontdue::Font::from_bytes(REGULAR, settings()).expect("bundled font");
        let bold = fontdue::Font::from_bytes(BOLD, settings()).expect("bundled font");
        let lm = regular.horizontal_line_metrics(px).expect("horizontal font");
        let cw = regular.metrics('M', px).advance_width.round().max(1.0) as usize;
        let ch = (lm.ascent - lm.descent + lm.line_gap).ceil().max(1.0) as usize;
        let base = (lm.ascent + lm.line_gap / 2.0).round() as i32;
        let thick = (px / 14.0).round().max(1.0) as usize;
        Fonts { regular, bold, px, cw, ch, base, thick, cache: Mutex::new(HashMap::new()) }
    }

    fn glyph(&self, c: char, bold: bool) -> Arc<Glyph> {
        let mut cache = self.cache.lock().unwrap();
        if let Some(g) = cache.get(&(c, bold)) {
            return g.clone();
        }
        let font = if bold { &self.bold } else { &self.regular };
        let g = if c as u32 >= 0x2500 && c as u32 <= 0x259f {
            boxes(c, self.cw, self.ch, self.thick).unwrap_or_else(|| self.raster(font, c))
        } else if font.lookup_glyph_index(c) == 0 {
            // a character the font does not have: a small box, so nothing goes missing silently
            let (w, h) = (self.cw.saturating_sub(2).max(2), (self.ch / 2).max(3));
            let mut a = vec![0u8; w * h];
            for y in 0..h {
                for x in 0..w {
                    if x == 0 || y == 0 || x == w - 1 || y == h - 1 {
                        a[y * w + x] = 170;
                    }
                }
            }
            Glyph { w, h, x: 1, y: self.base - h as i32, alpha: a }
        } else {
            self.raster(font, c)
        };
        let g = Arc::new(g);
        cache.insert((c, bold), g.clone());
        g
    }

    fn raster(&self, font: &fontdue::Font, c: char) -> Glyph {
        let (m, alpha) = font.rasterize(c, self.px);
        // (centred in the cell: the font's own advance is rounded to whole pixels)
        let x = m.xmin + ((self.cw as f32 - m.advance_width) / 2.0).round() as i32;
        Glyph { w: m.width, h: m.height, x, y: self.base - (m.ymin + m.height as i32), alpha }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw(&self, out: &mut [u8], w: usize, h: usize, x: usize, y: usize, cell_w: usize, c: char, bold: bool, fg: [u8; 3]) {
        let g = self.glyph(c, bold);
        // a wide character's glyph sits in the middle of its two cells
        let shift = if cell_w > self.cw { (cell_w - self.cw) as i32 / 2 } else { 0 };
        for gy in 0..g.h {
            let py = y as i32 + g.y + gy as i32;
            if py < 0 || py as usize >= h {
                continue;
            }
            for gx in 0..g.w {
                let a = g.alpha[gy * g.w + gx] as u32;
                if a == 0 {
                    continue;
                }
                let px = x as i32 + shift + g.x + gx as i32;
                if px < 0 || px as usize >= w {
                    continue;
                }
                let i = (py as usize * w + px as usize) * 4;
                for k in 0..3 {
                    let b = out[i + k] as u32;
                    out[i + k] = ((fg[k] as u32 * a + b * (255 - a) + 127) / 255) as u8;
                }
            }
        }
    }
}

/// Box-drawing lines and blocks drawn to the cell exactly (fonts leave gaps
/// between lines; htop, mc and tmux draw their frames with these).
fn boxes(c: char, cw: usize, ch: usize, t: usize) -> Option<Glyph> {
    let mut a = vec![0u8; cw * ch];
    let mut rect = |x0: usize, y0: usize, x1: usize, y1: usize, v: u8| {
        for y in y0.min(ch)..y1.min(ch) {
            for x in x0.min(cw)..x1.min(cw) {
                a[y * cw + x] = a[y * cw + x].max(v);
            }
        }
    };
    let (mx, my) = (cw / 2, ch / 2);
    let heavy = t * 2;
    // (left, right, up, down) arms: 0 none, 1 light, 2 heavy, 3 double
    let arms: Option<(u8, u8, u8, u8)> = match c {
        '─' => Some((1, 1, 0, 0)),
        '━' => Some((2, 2, 0, 0)),
        '│' => Some((0, 0, 1, 1)),
        '┃' => Some((0, 0, 2, 2)),
        '┌' | '╭' => Some((0, 1, 0, 1)),
        '┐' | '╮' => Some((1, 0, 0, 1)),
        '└' | '╰' => Some((0, 1, 1, 0)),
        '┘' | '╯' => Some((1, 0, 1, 0)),
        '├' => Some((0, 1, 1, 1)),
        '┤' => Some((1, 0, 1, 1)),
        '┬' => Some((1, 1, 0, 1)),
        '┴' => Some((1, 1, 1, 0)),
        '┼' => Some((1, 1, 1, 1)),
        '┏' => Some((0, 2, 0, 2)),
        '┓' => Some((2, 0, 0, 2)),
        '┗' => Some((0, 2, 2, 0)),
        '┛' => Some((2, 0, 2, 0)),
        '┣' => Some((0, 2, 2, 2)),
        '┫' => Some((2, 0, 2, 2)),
        '┳' => Some((2, 2, 0, 2)),
        '┻' => Some((2, 2, 2, 0)),
        '╋' => Some((2, 2, 2, 2)),
        '═' => Some((3, 3, 0, 0)),
        '║' => Some((0, 0, 3, 3)),
        '╔' => Some((0, 3, 0, 3)),
        '╗' => Some((3, 0, 0, 3)),
        '╚' => Some((0, 3, 3, 0)),
        '╝' => Some((3, 0, 3, 0)),
        '╠' => Some((0, 3, 3, 3)),
        '╣' => Some((3, 0, 3, 3)),
        '╦' => Some((3, 3, 0, 3)),
        '╩' => Some((3, 3, 3, 0)),
        '╬' => Some((3, 3, 3, 3)),
        _ => None,
    };
    if let Some((l, r, u, d)) = arms {
        let w = |k: u8| if k == 2 { heavy } else { t };
        let gap = t.max(1) + 1;
        // horizontal arms
        for (k, x0, x1) in [(l, 0, mx + t), (r, mx, cw)] {
            match k {
                1 | 2 => rect(x0, my - w(k) / 2, x1, my - w(k) / 2 + w(k), 255),
                3 => {
                    rect(x0, my - gap, x1, my - gap + t, 255);
                    rect(x0, my + gap - t + 1, x1, my + gap + 1, 255);
                }
                _ => {}
            }
        }
        for (k, y0, y1) in [(u, 0, my + t), (d, my, ch)] {
            match k {
                1 | 2 => rect(mx - w(k) / 2, y0, mx - w(k) / 2 + w(k), y1, 255),
                3 => {
                    rect(mx - gap, y0, mx - gap + t, y1, 255);
                    rect(mx + gap - t + 1, y0, mx + gap + 1, y1, 255);
                }
                _ => {}
            }
        }
    } else {
        match c {
            '█' => rect(0, 0, cw, ch, 255),
            '▀' => rect(0, 0, cw, my, 255),
            '▄' => rect(0, my, cw, ch, 255),
            '▌' => rect(0, 0, mx, ch, 255),
            '▐' => rect(mx, 0, cw, ch, 255),
            '░' => rect(0, 0, cw, ch, 64),
            '▒' => rect(0, 0, cw, ch, 128),
            '▓' => rect(0, 0, cw, ch, 192),
            // eighths: ▁▂▃▄▅▆▇ (bottom) and ▏▎▍▌▋▊▉ (left), used by bar charts
            '\u{2581}'..='\u{2587}' => {
                let n = c as usize - 0x2580;
                rect(0, ch - ch * n / 8, cw, ch, 255)
            }
            '\u{2589}'..='\u{258f}' => {
                let n = 0x2590 - c as usize;
                rect(0, 0, cw * n / 8, ch, 255)
            }
            _ => return None,
        }
    }
    Some(Glyph { w: cw, h: ch, x: 0, y: 0, alpha: a })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(cols: usize, rows: usize) -> (Screen, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (Screen::new(cols, rows, Proxy::new(tx)), rx)
    }

    #[test]
    fn text_colours_and_answers() {
        let (mut s, mut rx) = screen(40, 6);
        s.feed(b"hello \x1b[1;31mred\x1b[0m\r\nline two\x1b]0;my title\x07");
        assert_eq!(s.text(), "hello red\nline two");
        assert_eq!(s.title().as_deref(), Some("my title"));
        // the program asks where the cursor is: the emulator answers through the proxy
        s.feed(b"\x1b[6n");
        assert_eq!(rx.try_recv().unwrap(), b"\x1b[2;9R");
        // the alternate screen (vim, htop) and back
        s.feed(b"\x1b[?1049h\x1b[Hfull screen app");
        assert!(s.mode().contains(TermMode::ALT_SCREEN));
        assert!(s.text().starts_with("full screen app"));
        s.feed(b"\x1b[?1049l");
        assert!(s.text().starts_with("hello red"));
        // a resize keeps the content
        s.resize(20, 4, 8, 17);
        assert_eq!(s.size(), (20, 4));
        assert!(s.text().contains("hello red"));
    }

    #[test]
    fn selection_and_history() {
        let (mut s, _rx) = screen(30, 3);
        for i in 0..10 {
            s.feed(format!("line {i}\r\n").as_bytes());
        }
        assert!(!s.scrolled());
        s.scroll(3);
        assert!(s.scrolled());
        s.scroll_to_bottom();
        s.select_start(0, 0, false, false, false);
        s.select_to(5, 0, true);
        assert_eq!(s.selection().as_deref(), Some("line 8"));
        s.select_start(1, 1, false, true, false);
        assert_eq!(s.selection().as_deref(), Some("line"));
    }

    #[test]
    fn draws_cells() {
        let (mut s, _rx) = screen(12, 2);
        s.feed("ab \x1b[7mX\x1b[0m ─┼ é".as_bytes());
        let f = fonts(14.0);
        let mut buf = Vec::new();
        let (w, h) = s.draw(&f, &mut buf, true);
        assert_eq!((w, h), (12 * f.cw, 2 * f.ch));
        assert_eq!(buf.len(), w * h * 4);
        // the inverse X has a light background where the plain cells are dark
        let px = |x: usize, y: usize| &buf[(y * w + x) * 4..][..3];
        assert_eq!(px(1, 1), &BACKGROUND);
        let xcell = 3 * f.cw;
        assert_ne!(px(xcell + 1, 1), &BACKGROUND);
        // the box-drawing line reaches both edges of its cell
        let line = 5 * f.cw;
        let mid = f.ch / 2;
        assert_ne!(px(line, mid), &BACKGROUND);
        assert_ne!(px(line + f.cw - 1, mid), &BACKGROUND);
        if let Ok(dir) = std::env::var("RATTIB_TERM_PNG") {
            let _ = std::fs::write(format!("{dir}/term.rgba"), &buf);
            println!("{w}x{h}");
        }
    }
}

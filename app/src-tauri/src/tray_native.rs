//! Native Win32 Kat-styled self-drawn tray popup: zero WebView2, zero shadow,
//! zero extra Cargo dependencies, <5ms instant open with GDI ClearType text
//! and 4x SSAA / SDF anti-aliased vector graphics.

use crate::tray_controls::Node;
use crate::tray_popup::PopupSize;

pub const POPUP_WIDTH_LOGICAL: f32 = 308.0;
pub const POPUP_MAX_HEIGHT_LOGICAL: f32 = 560.0;
/// Keep row content inset from the native window edge.
pub const OUTER_PAD: f32 = 8.0;
pub const BORDER_WIDTH: f32 = 1.0;

const HEADER_H: f32 = 34.0;
const HEADER_MB: f32 = 4.0;
const NOTICE_H: f32 = 30.0;
const NOTICE_MB: f32 = 4.0;
const SEG_MB: f32 = 8.0;
const ROW_PAD: f32 = 10.0;
const DISABLED: f32 = 0.45;
const LABEL_H: f32 = 18.0;
const SEP_H: f32 = 11.0;
const SWITCH_KNOB_D: f32 = SWITCH_H - 4.0;
const SCROLLBAR_W: f32 = 4.0;

const LOGO_RGBA: &[u8] = include_bytes!("../icons/icon-128.rgba");
const LOGO_DIM: usize = 128;

// ============================================================================
// 1. Theme & Color Palette (generated from app/src/design/tokens.css by build.rs)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub fn with_alpha_scale(self, factor: f32) -> Self {
        let a = (f32::from(self.a) * factor.clamp(0.0, 1.0)).round() as u8;
        Self { a, ..self }
    }

    /// Blend `self` over an opaque RGB destination color (used to compute
    /// effective ClearType foreground color for dimmed/translucent text).
    pub fn over_opaque(self, bg: Color) -> Color {
        let a = f32::from(self.a) / 255.0;
        let inv = 1.0 - a;
        Color::rgb(
            (f32::from(self.r) * a + f32::from(bg.r) * inv).round() as u8,
            (f32::from(self.g) * a + f32::from(bg.g) * inv).round() as u8,
            (f32::from(self.b) * a + f32::from(bg.b) * inv).round() as u8,
        )
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub card: Color,
    pub selected: Color,
    pub track: Color,
    pub blue: Color,
    pub green: Color,
    pub purple: Color,
    pub indigo: Color,
    pub orange: Color,
    pub edge: Color,
    pub line: Color,
    pub hover: Color,
    pub notice: Color,
    pub solid: Color,
    pub on_solid: Color,
    pub accent: Color,
    pub text: Color,
    pub text2: Color,
    pub text3: Color,
    pub ok: Color,
    pub mid: Color,
    pub latency_bad: Color,
    pub bad: Color,
    pub bad_soft: Color,
    pub switch_off: Color,
    pub scroll: Color,
}

mod design {
    use super::{Color, Palette};
    include!(concat!(env!("OUT_DIR"), "/design_tokens.rs"));
}
pub use design::OUTER_RADIUS;
use design::{FS_META, FS_MICRO, FS_TITLE, ROW_GAP, ROW_H, ROW_RADIUS, SEG_INSET, SEG_RADIUS, SWITCH_H, SWITCH_W};

impl Palette {
    pub const fn for_theme(theme: Theme) -> Self {
        match theme {
            Theme::Dark => design::DARK,
            Theme::Light => design::LIGHT,
        }
    }

    pub fn tone_color(&self, tone: Option<&str>) -> Color {
        match tone {
            Some("ok") => self.ok,
            Some("mid") => self.mid,
            Some("bad") => self.latency_bad,
            _ => self.text3,
        }
    }
}

pub fn resolve_theme(theme: &str) -> Theme {
    match theme {
        "dark" => Theme::Dark,
        "light" => Theme::Light,
        _ => detect_system_theme(),
    }
}

#[cfg(windows)]
fn detect_system_theme() -> Theme {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
        .encode_utf16()
        .collect();
    let value: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();
    let mut data: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if status == 0 && data == 0 {
        Theme::Dark
    } else {
        Theme::Light
    }
}

#[cfg(not(windows))]
fn detect_system_theme() -> Theme {
    Theme::Light
}

pub fn copy_notice_for_id(id: &str) -> Option<&'static str> {
    match id {
        "k3-copy-ps" => Some("已复制 PowerShell 命令"),
        "k3-copy-cmd" => Some("已复制 CMD 命令"),
        "k3-copy-bash" => Some("已复制 Bash 命令"),
        _ => None,
    }
}

// ============================================================================
// 2. Geometry, Layout Engine, Hit Testing & Keyboard Navigation
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RectF {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl RectF {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn offset_y(&self, dy: f32) -> Self {
        Self {
            y: self.y + dy,
            ..*self
        }
    }

    pub fn right(&self) -> f32 {
        self.x + self.w
    }

    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    Tun,
    Shield,
    Copy,
    Window,
    Refresh,
    RotateCcw,
    Power,
    ChevRight,
    ChevLeft,
    Check,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontWeight {
    Regular,
    Medium,
    SemiBold,
}

/// The Windows face of a character, as in the main window: Segoe UI for letters, figures and
/// punctuation, Microsoft YaHei UI for Chinese and symbols. Never left to GDI font linking, whose
/// choice for Chinese depends on the system locale.
#[cfg_attr(not(windows), allow(dead_code))]
fn system_face(c: char) -> &'static str {
    if c < '\u{2190}' {
        "Segoe UI"
    } else {
        CJK_FACE
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
const CJK_FACE: &str = "Microsoft YaHei UI";

/// Byte offsets between which a label may be cut: never inside a flag or a joined emoji.
#[cfg_attr(not(windows), allow(dead_code))]
fn cuts(text: &str) -> Vec<usize> {
    let flag = |c: char| ('\u{1F1E6}'..='\u{1F1FF}').contains(&c);
    let (mut out, mut last, mut flags) = (Vec::new(), None, 0);
    for (i, c) in text.char_indices() {
        let joins = matches!(c, '\u{0300}'..='\u{036F}' | '\u{200D}' | '\u{20E3}' | '\u{3099}' | '\u{309A}' | '\u{FE00}'..='\u{FE0F}' | '\u{1F3FB}'..='\u{1F3FF}' | '\u{E0020}'..='\u{E007F}')
            || last == Some('\u{200D}')
            || (flag(c) && flags % 2 == 1);
        if i == 0 || !joins {
            out.push(i);
        }
        flags = if flag(c) { flags + 1 } else { 0 };
        last = Some(c);
    }
    out.push(text.len());
    out
}

/// A label as stretches of one face each.
#[cfg_attr(not(windows), allow(dead_code))]
fn face_runs(text: &str) -> Vec<(&'static str, &str)> {
    let mut runs: Vec<(&'static str, usize, usize)> = Vec::new();
    for w in cuts(text).windows(2) {
        let Some(c) = text[w[0]..w[1]].chars().next() else { continue };
        let face = system_face(c);
        match runs.last_mut() {
            Some(run) if run.0 == face => run.2 = w[1],
            _ => runs.push((face, w[0], w[1])),
        }
    }
    runs.into_iter().map(|(face, a, b)| (face, &text[a..b])).collect()
}

/// Shortens a label at its end, between whole characters.
#[cfg_attr(not(windows), allow(dead_code))]
fn elide(text: &str, room: i32, width: impl Fn(&str) -> i32) -> std::borrow::Cow<'_, str> {
    if width(text) <= room {
        return text.into();
    }
    let cuts = cuts(text);
    let shortened = |kept: usize| format!("{}\u{2026}", text[..cuts[kept]].trim_end());
    let (mut fits, mut over) = (0, cuts.len() - 1);
    while over - fits > 1 {
        let kept = (fits + over) / 2;
        if width(&shortened(kept)) <= room {
            fits = kept;
        } else {
            over = kept;
        }
    }
    shortened(fits).into()
}

#[derive(Debug, Clone, PartialEq)]
pub struct TextDraw {
    pub rect: RectF,
    pub text: String,
    pub size: f32,
    pub weight: FontWeight,
    pub color: Color,
    pub align: TextAlign,
    pub in_list: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ShapeDraw {
    RoundedRect {
        rect: RectF,
        radius: f32,
        color: Color,
        in_list: bool,
    },
    RoundedStroke {
        rect: RectF,
        radius: f32,
        stroke: f32,
        color: Color,
        in_list: bool,
    },
    Switch {
        rect: RectF,
        on: bool,
        disabled: bool,
        in_list: bool,
    },
    Logo {
        rect: RectF,
    },
    Icon {
        kind: IconKind,
        rect: RectF,
        color: Color,
        stroke: f32,
        in_list: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitTarget {
    Back,
    OpenSubmenu(Vec<String>),
    SelectItem {
        id: String,
        is_radio: bool,
        checked: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct InteractiveItem {
    pub rect: RectF,
    pub in_list: bool,
    pub enabled: bool,
    pub is_quit: bool,
    pub is_segment: bool,
    pub target: HitTarget,
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub width: f32,
    pub height: f32,
    pub list_rect: RectF,
    pub content_height: f32,
    pub max_scroll: f32,
    pub scroll_y: f32,
    pub items: Vec<InteractiveItem>,
    pub shapes: Vec<ShapeDraw>,
    pub texts: Vec<TextDraw>,
}

fn split_title(title: &str) -> (&str, &str) {
    for mark in ["：", ": ", " · ", " — "] {
        if let Some(i) = title.find(mark) {
            if i > 0 {
                return (&title[..i], &title[i + mark.len()..]);
            }
        }
    }
    (title, "")
}

/// Whether every id still stands for the same action.
#[cfg_attr(not(windows), allow(dead_code))]
fn same_actions(a: &[Node], b: &[Node]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| {
            a.id == b.id && a.action == b.action && same_actions(&a.children, &b.children)
        })
}

fn is_separator(n: &Node) -> bool {
    n.id.is_empty()
}

fn is_root_toggle(n: &Node) -> bool {
    !is_separator(n) && n.children.is_empty() && n.checked.is_some()
}

fn icon_for_id(id: &str) -> Option<IconKind> {
    match id {
        "show" => Some(IconKind::Window),
        "k3-proxy" => Some(IconKind::Shield),
        "k3-tun" => Some(IconKind::Tun),
        "copy-proxy" => Some(IconKind::Copy),
        "restart" => Some(IconKind::Refresh),
        "restart-app" | "restart_app" => Some(IconKind::RotateCcw),
        "quit" => Some(IconKind::Power),
        _ => None,
    }
}

fn tidy_nodes(nodes: &[Node]) -> Vec<&Node> {
    let mut out: Vec<&Node> = Vec::with_capacity(nodes.len());
    for n in nodes {
        if !is_separator(n) || (!out.is_empty() && !is_separator(out[out.len() - 1])) {
            out.push(n);
        }
    }
    while out.last().is_some_and(|n| is_separator(n)) {
        out.pop();
    }
    out
}

pub fn find_panel<'a>(nodes: &'a [Node], path: &[String]) -> Option<&'a Node> {
    let mut list = nodes;
    let mut current: Option<&Node> = None;
    for id in path {
        let next = list.iter().find(|n| &n.id == id)?;
        if next.children.is_empty() {
            return None;
        }
        current = Some(next);
        list = &next.children;
    }
    current
}

/// Arrange root nodes in the Kat card visual hierarchy while preserving every
/// node from `Snapshot::menu()`:
/// Mode segment -> System Proxy / TUN box -> Groups -> Copy Proxy ->
/// Bottom actions (Show Main Window, Restart Core, Restart App, Quit).
fn ordered_root_nodes(nodes: &[Node]) -> Vec<&Node> {
    let mut show_node: Option<&Node> = None;
    let mut rest: Vec<&Node> = Vec::with_capacity(nodes.len());
    for n in nodes {
        if n.id == "show" && show_node.is_none() {
            show_node = Some(n);
        } else {
            rest.push(n);
        }
    }
    if let Some(show) = show_node {
        let pos = rest
            .iter()
            .position(|n| n.id == "restart" || n.id == "restart-app" || n.id == "quit")
            .unwrap_or(rest.len());
        rest.insert(pos, show);
    }
    let mut out: Vec<&Node> = Vec::with_capacity(rest.len());
    for n in rest {
        if !is_separator(n) || (!out.is_empty() && !is_separator(out[out.len() - 1])) {
            out.push(n);
        }
    }
    while out.last().is_some_and(|n| is_separator(n)) {
        out.pop();
    }
    out
}

/// What a row shows at its right end.
enum Trailing<'a> {
    None,
    Open(&'a str),
    Badge(&'a str, Color),
    Switch(bool),
}

struct Row<'a> {
    rect: RectF,
    label: &'a str,
    icon: Option<IconKind>,
    enabled: bool,
    /// For choices: whether this is the chosen one. Its tick has a column of its own.
    choice: Option<bool>,
    trailing: Trailing<'a>,
    target: HitTarget,
}

/// Collects what the menu shows. Every line of the menu is a `row`.
struct Painter {
    pal: Palette,
    hovered: Option<usize>,
    items: Vec<InteractiveItem>,
    shapes: Vec<ShapeDraw>,
    texts: Vec<TextDraw>,
}

impl Painter {
    fn hit(&mut self, rect: RectF, in_list: bool, enabled: bool, is_segment: bool, target: HitTarget) -> bool {
        let index = self.items.len();
        let is_quit = matches!(&target, HitTarget::SelectItem { id, .. } if id == "quit");
        self.items.push(InteractiveItem { rect, in_list, enabled, is_quit, is_segment, target });
        enabled && self.hovered == Some(index)
    }

    fn fill(&mut self, rect: RectF, radius: f32, color: Color, in_list: bool) {
        self.shapes.push(ShapeDraw::RoundedRect { rect, radius, color, in_list });
    }

    fn icon(&mut self, kind: IconKind, x: f32, row: RectF, size: f32, color: Color, in_list: bool) {
        let rect = RectF::new(x, row.y + (row.h - size) * 0.5, size, size);
        self.shapes.push(ShapeDraw::Icon { kind, rect, color, stroke: 1.7, in_list });
    }

    #[allow(clippy::too_many_arguments)]
    fn text(&mut self, rect: RectF, text: &str, size: f32, weight: FontWeight, color: Color, align: TextAlign, in_list: bool) {
        self.texts.push(TextDraw { rect, text: text.to_owned(), size, weight, color, align, in_list });
    }

    fn separator(&mut self, x: f32, y: f32, w: f32) {
        self.fill(RectF::new(x + ROW_PAD, y + 5.0, w - 2.0 * ROW_PAD, 1.0), 0.0, self.pal.line, true);
    }

    fn row(&mut self, row: Row<'_>) {
        let Row { rect, label, icon, enabled, choice, trailing, target } = row;
        let current = choice == Some(true);
        let quit = matches!(&target, HitTarget::SelectItem { id, .. } if id == "quit");
        let hovered = self.hit(rect, true, enabled, false, target);
        let pal = self.pal;
        if current {
            // Preserve the latency colours over the selected row, even when focused.
            self.fill(rect, ROW_RADIUS, pal.notice.with_alpha_scale(0.20), true);
            self.shapes.push(ShapeDraw::RoundedStroke {
                rect, radius: ROW_RADIUS, stroke: if hovered { 2.0 } else { 1.5 }, color: pal.solid, in_list: true,
            });
        }
        if hovered && !current {
            self.fill(rect, ROW_RADIUS, if quit { pal.bad_soft } else { pal.hover.with_alpha_scale(0.35) }, true);
        }
        let dim = if enabled { 1.0 } else { DISABLED };
        let ink = if hovered && quit {
            pal.bad
        } else if current {
            pal.accent
        } else {
            pal.text
        }
        .with_alpha_scale(dim);
        let mut left = rect.x + ROW_PAD;
        if let Some(kind) = icon {
            let color = match kind {
                IconKind::Shield | IconKind::Tun if matches!(&trailing, Trailing::Switch(false)) => pal.switch_off,
                IconKind::Shield => pal.green,
                IconKind::Tun => pal.purple,
                IconKind::Copy => pal.indigo,
                IconKind::Window | IconKind::Refresh => pal.blue,
                IconKind::RotateCcw => pal.orange,
                IconKind::Power => pal.bad,
                _ => pal.text2,
            };
            self.icon(kind, left, rect, 18.0, color.with_alpha_scale(dim), true);
            left += 30.0;
        }
        if choice.is_some() {
            if current {
                self.icon(IconKind::Check, left - 1.0, rect, 14.0, ink, true);
            }
            left += 20.0;
        }
        let mut right = rect.right() - ROW_PAD;
        let aside = match trailing {
            Trailing::None => None,
            Trailing::Open(value) => {
                self.icon(IconKind::ChevRight, right - 12.0, rect, 14.0, pal.text3.with_alpha_scale(dim), true);
                right -= 18.0;
                (!value.is_empty()).then_some((value, 104.0, pal.text3))
            }
            Trailing::Badge(value, color) => Some((value, 58.0, color)),
            Trailing::Switch(on) => {
                let switch = RectF::new(right - SWITCH_W, rect.y + (rect.h - SWITCH_H) * 0.5, SWITCH_W, SWITCH_H);
                self.shapes.push(ShapeDraw::Switch { rect: switch, on, disabled: !enabled, in_list: true });
                right -= SWITCH_W + 8.0;
                None
            }
        };
        if let Some((value, width, color)) = aside {
            self.text(RectF::new(right - width, rect.y, width, rect.h), value, FS_MICRO, FontWeight::Regular, color.with_alpha_scale(dim), TextAlign::Right, true);
            right -= width + 6.0;
        }
        self.text(RectF::new(left, rect.y, (right - left).max(40.0), rect.h), label, FS_META, FontWeight::Regular, ink, TextAlign::Left, true);
    }
}

impl Layout {
    #[allow(clippy::too_many_arguments)]
    pub fn compute(
        nodes: &[Node],
        path: &[String],
        theme: Theme,
        busy: bool,
        notice: Option<&str>,
        hovered: Option<usize>,
        scroll_y: f32,
        min_height: f32,
        max_height: f32,
    ) -> Self {
        let pal = Palette::for_theme(theme);
        let width = POPUP_WIDTH_LOGICAL;
        let x = OUTER_PAD;
        let w = width - 2.0 * OUTER_PAD;
        let max_h = max_height.clamp(120.0, POPUP_MAX_HEIGHT_LOGICAL);
        let panel = if path.is_empty() { None } else { find_panel(nodes, path) };
        let mut p = Painter { pal, hovered, items: Vec::new(), shapes: Vec::new(), texts: Vec::new() };

        // --- Header ---
        let header = RectF::new(x, OUTER_PAD, w, HEADER_H);
        if let Some(sub) = panel {
            let parent_title = if path.len() > 1 && !(path.len() == 2 && path[0] == "groups") {
                find_panel(nodes, &path[..path.len() - 1]).map(|p| split_title(&p.title).0).unwrap_or("Kat")
            } else {
                "Kat"
            };
            let back_w = (44.0 + (parent_title.chars().count().min(8) as f32) * 9.0).clamp(66.0, 118.0);
            let back = RectF::new(x + 3.0, header.y + 3.0, back_w, 28.0);
            if p.hit(back, false, true, false, HitTarget::Back) {
                p.fill(back, ROW_RADIUS, pal.hover, false);
            }
            p.icon(IconKind::ChevLeft, back.x + 5.0, back, 14.0, pal.accent, false);
            p.text(RectF::new(back.x + 22.0, back.y, back.w - 26.0, back.h), parent_title, FS_META, FontWeight::Medium, pal.accent, TextAlign::Left, false);
            let title_x = back.right() + 6.0;
            let title = RectF::new(title_x, header.y, (header.right() - ROW_PAD - title_x).max(40.0), HEADER_H);
            p.text(title, split_title(&sub.title).0, FS_META, FontWeight::SemiBold, pal.text, TextAlign::Right, false);
        } else {
            p.shapes.push(ShapeDraw::Logo { rect: RectF::new(x + 8.0, header.y + 7.0, 20.0, 20.0) });
            p.text(RectF::new(x + 36.0, header.y, w - 44.0, HEADER_H), "Kat", FS_TITLE, FontWeight::SemiBold, pal.text, TextAlign::Left, false);
        }
        let mut cursor_y = header.bottom() + HEADER_MB;

        // --- Optional notice, strictly below the header ---
        if let Some(msg) = notice.filter(|m| !m.is_empty()) {
            let rect = RectF::new(x, cursor_y, w, NOTICE_H);
            p.fill(rect, ROW_RADIUS, pal.notice, false);
            p.icon(IconKind::Info, rect.x + ROW_PAD, rect, 14.0, pal.accent, false);
            p.text(RectF::new(rect.x + 32.0, rect.y, rect.w - 40.0, rect.h), msg, FS_MICRO, FontWeight::Medium, pal.text2, TextAlign::Left, false);
            cursor_y += NOTICE_H + NOTICE_MB;
        }

        // --- Rows, in list coordinates starting at list_top ---
        let list_top = cursor_y;
        let mut y = list_top;
        let list = match panel {
            Some(sub) => tidy_nodes(&sub.children),
            None => ordered_root_nodes(nodes),
        };
        for (i, n) in list.iter().enumerate() {
            let gap = if i + 1 < list.len() { ROW_GAP } else { 0.0 };
            if is_separator(n) {
                p.separator(x, y, w);
                y += SEP_H;
                continue;
            }
            // Mode: the interface's segmented control
            if panel.is_none()
                && n.id == "mode"
                && !n.children.is_empty()
                && n.children.iter().all(|c| c.checked.is_some() && c.children.is_empty())
            {
                let track = RectF::new(x, y, w, ROW_H);
                p.fill(track, ROW_RADIUS, pal.track, true);
                let cell_w = track.w / n.children.len() as f32;
                for (ci, child) in n.children.iter().enumerate() {
                    let cell = RectF::new(track.x + ci as f32 * cell_w, track.y, cell_w, track.h);
                    let checked = child.checked == Some(true);
                    let enabled = !busy && n.enabled && child.enabled;
                    let target = HitTarget::SelectItem { id: child.id.clone(), is_radio: true, checked };
                    let hovered = p.hit(cell, true, enabled, true, target);
                    let dim = if enabled { 1.0 } else { DISABLED };
                    // Only the visible thumb is inset. Keep the full cell for hit testing and text.
                    let thumb = RectF::new(
                        cell.x + SEG_INSET, cell.y + SEG_INSET,
                        cell.w - 2.0 * SEG_INSET, cell.h - 2.0 * SEG_INSET,
                    );
                    if checked {
                        p.fill(thumb, SEG_RADIUS, pal.selected.with_alpha_scale(dim), true);
                        if hovered {
                            p.shapes.push(ShapeDraw::RoundedStroke {
                                rect: thumb, radius: SEG_RADIUS, stroke: 1.5, color: pal.solid, in_list: true,
                            });
                        }
                    } else if hovered {
                        p.fill(thumb, SEG_RADIUS, pal.hover, true);
                    }
                    let ink = if checked || hovered { pal.text } else { pal.text2 };
                    p.text(cell, &child.title, FS_META, FontWeight::Medium, ink.with_alpha_scale(dim), TextAlign::Center, true);
                }
                y += ROW_H + SEG_MB;
                continue;
            }
            // Policy groups: a label and one row per group
            if panel.is_none() && n.id == "groups" && !n.children.is_empty() {
                p.text(RectF::new(x + ROW_PAD, y, w - 2.0 * ROW_PAD, LABEL_H), split_title(&n.title).0, FS_MICRO, FontWeight::Regular, pal.text3, TextAlign::Left, true);
                y += LABEL_H + 6.0;
                for (gi, g) in n.children.iter().enumerate() {
                    let (label, value) = split_title(&g.title);
                    p.row(Row {
                        rect: RectF::new(x, y, w, ROW_H),
                        label,
                        icon: None,
                        enabled: !busy && n.enabled && g.enabled,
                        choice: None,
                        trailing: Trailing::Open(value),
                        target: HitTarget::OpenSubmenu(vec![n.id.clone(), g.id.clone()]),
                    });
                    y += ROW_H + if gi + 1 < n.children.len() { ROW_GAP } else { 0.0 };
                }
                continue;
            }

            let opens = !n.children.is_empty();
            let switch = panel.is_none() && is_root_toggle(n);
            let choice = panel.is_some() && !opens && n.checked.is_some();
            let checked = n.checked == Some(true);
            let (label, value) = if opens && panel.is_some() { split_title(&n.title) } else { (n.title.as_str(), "") };
            let trailing = if opens {
                Trailing::Open(value)
            } else if switch {
                Trailing::Switch(checked)
            } else if choice {
                match n.detail.as_deref() {
                    Some(detail) => Trailing::Badge(detail, pal.tone_color(n.tone.as_deref())),
                    None if n.id.starts_with("k3-member-") && !n.id.ends_with("-auto") => Trailing::Badge("—", pal.text3),
                    None => Trailing::None,
                }
            } else {
                Trailing::None
            };
            let target = if opens {
                let mut next = path.to_vec();
                next.push(n.id.clone());
                HitTarget::OpenSubmenu(next)
            } else {
                HitTarget::SelectItem { id: n.id.clone(), is_radio: choice, checked: checked && (choice || switch) }
            };
            p.row(Row {
                rect: RectF::new(x, y, w, ROW_H),
                label,
                icon: if panel.is_none() { icon_for_id(&n.id) } else { None },
                // Retain the model's explicit busy-time exceptions. The host
                // rechecks lifecycle admission and the copy revision on use.
                enabled: n.enabled && !(panel.is_none() && n.id == "groups") &&
                    (!busy || matches!(n.id.as_str(), "show" | "quit" | "copy-proxy" | "k3-copy-ps" | "k3-copy-cmd" | "k3-copy-bash")),
                choice: choice.then_some(checked),
                trailing,
                target,
            });
            y += ROW_H + gap;
        }
        let Painter { items, shapes, texts, .. } = p;

        let content_height = (y - list_top).max(ROW_H);
        let natural_height = list_top + content_height + OUTER_PAD;
        let height = natural_height.max(min_height).min(max_h);
        let list_h = (height - list_top - OUTER_PAD).max(1.0);
        let list_rect = RectF::new(x, list_top, w, list_h);
        let max_scroll = (content_height - list_h).max(0.0);
        let clamped_scroll = scroll_y.clamp(0.0, max_scroll);

        Self {
            width,
            height,
            list_rect,
            content_height,
            max_scroll,
            scroll_y: clamped_scroll,
            items,
            shapes,
            texts,
        }
    }

    pub fn physical_size(&self, scale: f64) -> PopupSize {
        PopupSize {
            width: ((f64::from(self.width) * scale).round() as u32).max(1),
            height: ((f64::from(self.height) * scale).round() as u32).max(1),
        }
    }

    pub fn scroll_thumb(&self) -> Option<RectF> {
        if self.max_scroll <= 0.5 || self.content_height <= 1.0 {
            return None;
        }
        let list = self.list_rect;
        let h = (list.h * (list.h / self.content_height).clamp(0.12, 1.0)).max(24.0);
        let travel = (list.h - h).max(0.0) * (self.scroll_y / self.max_scroll).clamp(0.0, 1.0);
        Some(RectF::new(list.right() - SCROLLBAR_W - 1.0, list.y + travel, SCROLLBAR_W, h))
    }

    pub fn hit_test(&self, lx: f32, ly: f32) -> Option<usize> {
        // The scrollbar strip lies over the rows' right edge; it picks nothing.
        // One more pixel covers its blended edge at fractional scales.
        if self.list_rect.contains(lx, ly) && self.scroll_thumb().is_some_and(|t| lx >= t.x - 1.0) {
            return None;
        }
        for (idx, item) in self.items.iter().enumerate() {
            if !item.enabled {
                continue;
            }
            if item.in_list {
                if !self.list_rect.contains(lx, ly) {
                    continue;
                }
                if item.rect.offset_y(-self.scroll_y).contains(lx, ly) {
                    return Some(idx);
                }
            } else if item.rect.contains(lx, ly) {
                return Some(idx);
            }
        }
        None
    }

    /// Move keyboard highlight up/down among enabled items, returning the next
    /// item index and updated scroll offset to keep it visible.
    pub fn step_focus(&self, current: Option<usize>, delta: i32) -> (Option<usize>, f32) {
        let enabled: Vec<usize> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, it)| it.enabled.then_some(i))
            .collect();
        if enabled.is_empty() {
            return (None, self.scroll_y);
        }
        let next = match current.and_then(|c| enabled.iter().position(|&x| x == c)) {
            Some(pos) => {
                let len = enabled.len() as i32;
                enabled[((pos as i32 + delta).rem_euclid(len)) as usize]
            }
            None => {
                if delta >= 0 {
                    enabled[0]
                } else {
                    *enabled.last().unwrap()
                }
            }
        };
        let mut next_scroll = self.scroll_y;
        let item = &self.items[next];
        if item.in_list && self.max_scroll > 0.0 {
            let item_top = item.rect.y - self.list_rect.y;
            let item_bot = item_top + item.rect.h;
            if item_top < next_scroll {
                next_scroll = item_top;
            } else if item_bot > next_scroll + self.list_rect.h {
                next_scroll = item_bot - self.list_rect.h;
            }
            next_scroll = next_scroll.clamp(0.0, self.max_scroll);
        }
        (Some(next), next_scroll)
    }
}

// ============================================================================
// 3. Pure Rust 4x SSAA / SDF Anti-Aliased Vector Rasterizer (BGRA 32-bit)
// ============================================================================

#[inline]
fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let r = r.min(hx).min(hy).max(0.0);
    let qx = (px - cx).abs() - (hx - r);
    let qy = (py - cy).abs() - (hy - r);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
}

#[inline]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 1e-6 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

#[inline]
fn sd_circle_ring(px: f32, py: f32, cx: f32, cy: f32, r: f32) -> f32 {
    ((px - cx).hypot(py - cy) - r).abs()
}

#[inline]
fn sd_arc(px: f32, py: f32, cx: f32, cy: f32, r: f32, a0: f32, a1: f32) -> f32 {
    let dx = px - cx;
    let dy = py - cy;
    let mut ang = dy.atan2(dx);
    while ang < a0 {
        ang += std::f32::consts::TAU;
    }
    while ang > a0 + std::f32::consts::TAU {
        ang -= std::f32::consts::TAU;
    }
    if ang <= a1 {
        (dx.hypot(dy) - r).abs()
    } else {
        let p0x = cx + r * a0.cos();
        let p0y = cy + r * a0.sin();
        let p1x = cx + r * a1.cos();
        let p1y = cy + r * a1.sin();
        (px - p0x).hypot(py - p0y).min((px - p1x).hypot(py - p1y))
    }
}

/// Evaluate exact SDF in 24x24 icon coordinates (matching `app/src/components/Icon.tsx`).
fn icon_sdf_24(kind: IconKind, x: f32, y: f32) -> f32 {
    match kind {
        IconKind::Tun => {
            let chip = sd_rounded_box(x, y, 12.0, 12.0, 4.0, 4.0, 0.0).abs();
            chip.min(sd_segment(x, y, 4.0, 12.0, 8.0, 12.0))
                .min(sd_segment(x, y, 16.0, 12.0, 20.0, 12.0))
        }
        IconKind::Shield => {
            let d1 = sd_segment(x, y, 12.0, 3.0, 19.5, 6.0);
            let d2 = sd_segment(x, y, 12.0, 3.0, 4.5, 6.0);
            let d3 = sd_segment(x, y, 19.5, 6.0, 19.5, 11.5);
            let d4 = sd_segment(x, y, 4.5, 6.0, 4.5, 11.5);
            let d5 = sd_segment(x, y, 19.5, 11.5, 18.2, 16.1);
            let d6 = sd_segment(x, y, 18.2, 16.1, 15.4, 19.3);
            let d7 = sd_segment(x, y, 15.4, 19.3, 12.0, 21.0);
            let d8 = sd_segment(x, y, 4.5, 11.5, 5.8, 16.1);
            let d9 = sd_segment(x, y, 5.8, 16.1, 8.6, 19.3);
            let d10 = sd_segment(x, y, 8.6, 19.3, 12.0, 21.0);
            d1.min(d2)
                .min(d3)
                .min(d4)
                .min(d5)
                .min(d6)
                .min(d7)
                .min(d8)
                .min(d9)
                .min(d10)
        }
        IconKind::Copy => {
            let front = sd_rounded_box(x, y, 14.0, 14.0, 5.5, 5.5, 2.0).abs();
            let b_top = sd_segment(x, y, 6.5, 4.5, 13.5, 4.5);
            let b_left = sd_segment(x, y, 4.5, 6.5, 4.5, 13.5);
            let b_tl = sd_arc(
                x,
                y,
                6.5,
                6.5,
                2.0,
                std::f32::consts::PI,
                std::f32::consts::PI * 1.5,
            );
            let b_tr = sd_arc(
                x,
                y,
                13.5,
                6.5,
                2.0,
                std::f32::consts::PI * 1.5,
                std::f32::consts::TAU,
            );
            let b_bl = sd_arc(
                x,
                y,
                6.5,
                13.5,
                2.0,
                std::f32::consts::FRAC_PI_2,
                std::f32::consts::PI,
            );
            let b_stub_r = sd_segment(x, y, 15.5, 6.5, 15.5, 8.5);
            let b_stub_b = sd_segment(x, y, 6.5, 15.5, 8.5, 15.5);
            front
                .min(b_top)
                .min(b_left)
                .min(b_tl)
                .min(b_tr)
                .min(b_bl)
                .min(b_stub_r)
                .min(b_stub_b)
        }
        IconKind::Window => {
            let d1 = sd_rounded_box(x, y, 12.0, 12.0, 8.5, 7.5, 2.5).abs();
            let d2 = sd_segment(x, y, 3.5, 9.0, 20.5, 9.0);
            d1.min(d2)
        }
        IconKind::Refresh => {
            let pi = std::f32::consts::PI;
            let a1 = sd_arc(x, y, 12.0, 12.0, 8.0, pi * 1.18, pi * 1.96);
            let h1 = sd_segment(x, y, 4.5, 3.5, 4.5, 7.5)
                .min(sd_segment(x, y, 4.5, 7.5, 8.5, 7.5));
            let a2 = sd_arc(x, y, 12.0, 12.0, 8.0, pi * 0.18, pi * 0.96);
            let h2 = sd_segment(x, y, 19.5, 20.5, 19.5, 16.5)
                .min(sd_segment(x, y, 19.5, 16.5, 15.5, 16.5));
            a1.min(h1).min(a2).min(h2)
        }
        IconKind::RotateCcw => {
            let pi = std::f32::consts::PI;
            let arc = sd_arc(x, y, 12.0, 12.0, 7.5, -pi * 0.72, pi * 1.0);
            let h1 = sd_segment(x, y, 4.5, 4.5, 4.5, 8.5);
            let h2 = sd_segment(x, y, 4.5, 8.5, 8.5, 8.5);
            arc.min(h1).min(h2)
        }
        IconKind::Power => {
            let pi = std::f32::consts::PI;
            let stem = sd_segment(x, y, 12.0, 3.5, 12.0, 11.5);
            let arc = sd_arc(x, y, 12.0, 12.5, 7.5, -pi * 0.25, pi * 1.25);
            stem.min(arc)
        }
        IconKind::ChevRight => {
            sd_segment(x, y, 9.5, 6.5, 15.0, 12.0).min(sd_segment(x, y, 15.0, 12.0, 9.5, 17.5))
        }
        IconKind::ChevLeft => {
            sd_segment(x, y, 14.5, 6.5, 9.0, 12.0).min(sd_segment(x, y, 9.0, 12.0, 14.5, 17.5))
        }
        IconKind::Check => {
            sd_segment(x, y, 5.0, 12.5, 9.5, 17.0).min(sd_segment(x, y, 9.5, 17.0, 19.0, 7.5))
        }
        IconKind::Info => {
            let ring = sd_circle_ring(x, y, 12.0, 12.0, 8.5);
            let stem = sd_segment(x, y, 12.0, 11.2, 12.0, 16.2);
            let dot = (x - 12.0).hypot(y - 8.0);
            ring.min(stem).min(dot)
        }
    }
}

pub struct Canvas<'a> {
    pub width: usize,
    pub height: usize,
    pub scale: f32,
    /// BGRA 32-bit top-down buffer (`width * height * 4` bytes).
    pub bgra: &'a mut [u8],
}

impl<'a> Canvas<'a> {
    pub fn new(width: usize, height: usize, scale: f32, bgra: &'a mut [u8]) -> Self {
        debug_assert_eq!(bgra.len(), width * height * 4);
        Self {
            width,
            height,
            scale,
            bgra,
        }
    }

    pub fn fill_opaque_bg(&mut self, color: Color) {
        for px in self.bgra.chunks_exact_mut(4) {
            px[0] = color.b;
            px[1] = color.g;
            px[2] = color.r;
            px[3] = 255;
        }
    }

    #[inline]
    fn blend_pixel(&mut self, x: usize, y: usize, color: Color, cov: f32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let a = (f32::from(color.a) / 255.0) * cov.clamp(0.0, 1.0);
        if a <= 0.001 {
            return;
        }
        let idx = (y * self.width + x) * 4;
        let inv = 1.0 - a;
        self.bgra[idx] = (f32::from(color.b) * a + f32::from(self.bgra[idx]) * inv).round() as u8;
        self.bgra[idx + 1] =
            (f32::from(color.g) * a + f32::from(self.bgra[idx + 1]) * inv).round() as u8;
        self.bgra[idx + 2] =
            (f32::from(color.r) * a + f32::from(self.bgra[idx + 2]) * inv).round() as u8;
        self.bgra[idx + 3] = 255;
    }

    fn clip_bounds(&self, rect: RectF, clip: Option<RectF>) -> Option<(usize, usize, usize, usize)> {
        let s = self.scale;
        let mut x0 = rect.x * s;
        let mut y0 = rect.y * s;
        let mut x1 = rect.right() * s;
        let mut y1 = rect.bottom() * s;
        if let Some(c) = clip {
            x0 = x0.max(c.x * s);
            y0 = y0.max(c.y * s);
            x1 = x1.min(c.right() * s);
            y1 = y1.min(c.bottom() * s);
        }
        let ix0 = (x0.floor() - 1.0).max(0.0) as usize;
        let iy0 = (y0.floor() - 1.0).max(0.0) as usize;
        let ix1 = (x1.ceil() + 1.0).min(self.width as f32).max(0.0) as usize;
        let iy1 = (y1.ceil() + 1.0).min(self.height as f32).max(0.0) as usize;
        (ix0 < ix1 && iy0 < iy1).then_some((ix0, iy0, ix1, iy1))
    }

    pub fn fill_rounded_rect(&mut self, rect: RectF, radius: f32, color: Color, clip: Option<RectF>) {
        if color.a == 0 {
            return;
        }
        let Some((x0, y0, x1, y1)) = self.clip_bounds(rect, clip) else {
            return;
        };
        let s = self.scale;
        let cx = (rect.x + rect.w * 0.5) * s;
        let cy = (rect.y + rect.h * 0.5) * s;
        let hx = rect.w * 0.5 * s;
        let hy = rect.h * 0.5 * s;
        let r = radius * s;
        let (clip_y0, clip_y1) = clip
            .map(|c| (c.y * s, c.bottom() * s))
            .unwrap_or((0.0, self.height as f32));

        for py in y0..y1 {
            let fy = py as f32 + 0.5;
            if fy < clip_y0 || fy > clip_y1 {
                continue;
            }
            for px in x0..x1 {
                let fx = px as f32 + 0.5;
                let sd = sd_rounded_box(fx, fy, cx, cy, hx, hy, r);
                let cov = (0.5 - sd).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    pub fn stroke_rounded_rect(
        &mut self,
        rect: RectF,
        radius: f32,
        stroke: f32,
        color: Color,
        clip: Option<RectF>,
    ) {
        if color.a == 0 {
            return;
        }
        let Some((x0, y0, x1, y1)) = self.clip_bounds(rect, clip) else {
            return;
        };
        let s = self.scale;
        let sw = (stroke * s).max(1.0);
        let cx = (rect.x + rect.w * 0.5) * s;
        let cy = (rect.y + rect.h * 0.5) * s;
        let hx = (rect.w * 0.5 * s - sw * 0.5).max(0.5);
        let hy = (rect.h * 0.5 * s - sw * 0.5).max(0.5);
        let r = (radius * s - sw * 0.5).max(0.0);
        let (clip_y0, clip_y1) = clip
            .map(|c| (c.y * s, c.bottom() * s))
            .unwrap_or((0.0, self.height as f32));

        for py in y0..y1 {
            let fy = py as f32 + 0.5;
            if fy < clip_y0 || fy > clip_y1 {
                continue;
            }
            for px in x0..x1 {
                let fx = px as f32 + 0.5;
                let sd = sd_rounded_box(fx, fy, cx, cy, hx, hy, r).abs() - sw * 0.5;
                let cov = (0.5 - sd).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    pub fn fill_circle(&mut self, cx_l: f32, cy_l: f32, r_l: f32, color: Color, clip: Option<RectF>) {
        let rect = RectF::new(cx_l - r_l - 1.0, cy_l - r_l - 1.0, 2.0 * (r_l + 1.0), 2.0 * (r_l + 1.0));
        let Some((x0, y0, x1, y1)) = self.clip_bounds(rect, clip) else {
            return;
        };
        let s = self.scale;
        let cx = cx_l * s;
        let cy = cy_l * s;
        let r = r_l * s;
        let (clip_y0, clip_y1) = clip
            .map(|c| (c.y * s, c.bottom() * s))
            .unwrap_or((0.0, self.height as f32));

        for py in y0..y1 {
            let fy = py as f32 + 0.5;
            if fy < clip_y0 || fy > clip_y1 {
                continue;
            }
            for px in x0..x1 {
                let fx = px as f32 + 0.5;
                let sd = (fx - cx).hypot(fy - cy) - r;
                let cov = (0.5 - sd).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    pub fn draw_switch(&mut self, rect: RectF, on: bool, disabled: bool, pal: &Palette, clip: Option<RectF>) {
        let alpha_scale = if disabled { 0.45 } else { 1.0 };
        let track_color = (if on { pal.solid } else { pal.switch_off }).with_alpha_scale(alpha_scale);
        self.fill_rounded_rect(rect, rect.h * 0.5, track_color, clip);

        let r = SWITCH_KNOB_D * 0.5;
        let inset = (rect.h - SWITCH_KNOB_D) * 0.5;
        let cx = if on {
            rect.right() - inset - r
        } else {
            rect.x + inset + r
        };
        let cy = rect.y + rect.h * 0.5;
        let knob_color = (if on { pal.on_solid } else { Color::rgb(255, 255, 255) }).with_alpha_scale(alpha_scale);
        self.fill_circle(cx, cy, r, knob_color, clip);
    }

    pub fn draw_logo(&mut self, rect: RectF) {
        let Some((x0, y0, x1, y1)) = self.clip_bounds(rect, None) else {
            return;
        };
        let s = self.scale;
        let rx = rect.x * s;
        let ry = rect.y * s;
        let rw = (rect.w * s).max(1.0);
        let rh = (rect.h * s).max(1.0);

        for py in y0..y1 {
            let v = ((py as f32 + 0.5) - ry) / rh;
            if !(0.0..=1.0).contains(&v) {
                continue;
            }
            let sy = (v * LOGO_DIM as f32 - 0.5).clamp(0.0, (LOGO_DIM - 1) as f32);
            let y_i0 = sy.floor() as usize;
            let y_i1 = (y_i0 + 1).min(LOGO_DIM - 1);
            let fy = sy - y_i0 as f32;

            for px in x0..x1 {
                let u = ((px as f32 + 0.5) - rx) / rw;
                if !(0.0..=1.0).contains(&u) {
                    continue;
                }
                let sx = (u * LOGO_DIM as f32 - 0.5).clamp(0.0, (LOGO_DIM - 1) as f32);
                let x_i0 = sx.floor() as usize;
                let x_i1 = (x_i0 + 1).min(LOGO_DIM - 1);
                let fx = sx - x_i0 as f32;

                let sample = |ix: usize, iy: usize| -> [f32; 4] {
                    let o = (iy * LOGO_DIM + ix) * 4;
                    [
                        f32::from(LOGO_RGBA[o]),
                        f32::from(LOGO_RGBA[o + 1]),
                        f32::from(LOGO_RGBA[o + 2]),
                        f32::from(LOGO_RGBA[o + 3]),
                    ]
                };
                let c00 = sample(x_i0, y_i0);
                let c10 = sample(x_i1, y_i0);
                let c01 = sample(x_i0, y_i1);
                let c11 = sample(x_i1, y_i1);

                let mut premul = [0.0_f32; 4];
                let weights = [
                    (1.0 - fx) * (1.0 - fy),
                    fx * (1.0 - fy),
                    (1.0 - fx) * fy,
                    fx * fy,
                ];
                let cs = [c00, c10, c01, c11];
                for k in 0..4 {
                    let w = weights[k];
                    let a = cs[k][3] / 255.0;
                    premul[0] += cs[k][0] * a * w;
                    premul[1] += cs[k][1] * a * w;
                    premul[2] += cs[k][2] * a * w;
                    premul[3] += cs[k][3] * w;
                }
                let a = premul[3] / 255.0;
                if a > 0.002 {
                    let r = (premul[0] / a).clamp(0.0, 255.0).round() as u8;
                    let g = (premul[1] / a).clamp(0.0, 255.0).round() as u8;
                    let b = (premul[2] / a).clamp(0.0, 255.0).round() as u8;
                    self.blend_pixel(px, py, Color::rgb(r, g, b), a);
                }
            }
        }
    }

    /// 4x4 SSAA SDF vector icon rasterization (crisp at 100%-250% DPI).
    pub fn draw_icon(
        &mut self,
        kind: IconKind,
        rect: RectF,
        color: Color,
        stroke_24: f32,
        clip: Option<RectF>,
    ) {
        if color.a == 0 {
            return;
        }
        let Some((x0, y0, x1, y1)) = self.clip_bounds(rect, clip) else {
            return;
        };
        let s = self.scale;
        let rx = rect.x * s;
        let ry = rect.y * s;
        let rw = (rect.w * s).max(1.0);
        let rh = (rect.h * s).max(1.0);
        let half_stroke = stroke_24 * 0.5;
        let aa_units = (24.0 / rw).max(0.35) * 0.45;
        let (clip_y0, clip_y1) = clip
            .map(|c| (c.y * s, c.bottom() * s))
            .unwrap_or((0.0, self.height as f32));
        const SUB: [f32; 4] = [0.125, 0.375, 0.625, 0.875];

        for py in y0..y1 {
            let cy_f = py as f32 + 0.5;
            if cy_f < clip_y0 || cy_f > clip_y1 {
                continue;
            }
            for px in x0..x1 {
                let mut acc = 0.0_f32;
                for &oy in &SUB {
                    let v = ((py as f32 + oy) - ry) / rh * 24.0;
                    for &ox in &SUB {
                        let u = ((px as f32 + ox) - rx) / rw * 24.0;
                        let d = icon_sdf_24(kind, u, v) - half_stroke;
                        let cov = (0.5 - d / aa_units).clamp(0.0, 1.0);
                        acc += cov;
                    }
                }
                let cov = acc / 16.0;
                if cov > 0.004 {
                    self.blend_pixel(px, py, color, cov);
                }
            }
        }
    }

    pub fn draw_layout_shapes(&mut self, layout: &Layout, theme: Theme) {
        let pal = Palette::for_theme(theme);
        self.fill_opaque_bg(pal.card);
        let list_clip = Some(layout.list_rect);
        let dy = -layout.scroll_y;

        for shape in &layout.shapes {
            match *shape {
                ShapeDraw::RoundedRect {
                    rect,
                    radius,
                    color,
                    in_list,
                } => {
                    let (r, clip) = if in_list {
                        (rect.offset_y(dy), list_clip)
                    } else {
                        (rect, None)
                    };
                    self.fill_rounded_rect(r, radius, color, clip);
                }
                ShapeDraw::RoundedStroke {
                    rect,
                    radius,
                    stroke,
                    color,
                    in_list,
                } => {
                    let (r, clip) = if in_list {
                        (rect.offset_y(dy), list_clip)
                    } else {
                        (rect, None)
                    };
                    self.stroke_rounded_rect(r, radius, stroke, color, clip);
                }
                ShapeDraw::Switch {
                    rect,
                    on,
                    disabled,
                    in_list,
                } => {
                    let (r, clip) = if in_list {
                        (rect.offset_y(dy), list_clip)
                    } else {
                        (rect, None)
                    };
                    self.draw_switch(r, on, disabled, &pal, clip);
                }
                ShapeDraw::Logo { rect } => {
                    self.draw_logo(rect);
                }
                ShapeDraw::Icon {
                    kind,
                    rect,
                    color,
                    stroke,
                    in_list,
                } => {
                    let (r, clip) = if in_list {
                        (rect.offset_y(dy), list_clip)
                    } else {
                        (rect, None)
                    };
                    self.draw_icon(kind, r, color, stroke, clip);
                }
            }
        }

        // Thin rounded scrollbar thumb when the list overflows
        if let Some(thumb) = layout.scroll_thumb() {
            self.fill_rounded_rect(thumb, SCROLLBAR_W * 0.5, pal.scroll, list_clip);
        }
    }

    /// Stage 3 post-pass (runs AFTER GDI ClearType text rendering):
    /// - Restores `alpha = 255` for all interior card pixels (preserving GDI
    ///   ClearType RGB glyphs where GDI zeroed the alpha channel).
    /// - Composites the crisp 1px rounded card border using SDF coverage.
    /// - Clears pixels outside the rounded card to `[0, 0, 0, 0]` (zero shadow).
    /// - Premultiplies BGRA on anti-aliased corner edge pixels for `UpdateLayeredWindow`.
    pub fn finalize_card_alpha_and_border(&mut self, theme: Theme) {
        let pal = Palette::for_theme(theme);
        let w = self.width as f32;
        let h = self.height as f32;
        let cx = w * 0.5;
        let cy = h * 0.5;
        let hx = w * 0.5;
        let hy = h * 0.5;
        let r = OUTER_RADIUS * self.scale;
        let border_px = (BORDER_WIDTH * self.scale).max(1.0);
        let ba = f32::from(pal.edge.a) / 255.0;

        for py in 0..self.height {
            let fy = py as f32 + 0.5;
            for px in 0..self.width {
                let fx = px as f32 + 0.5;
                let sd = sd_rounded_box(fx, fy, cx, cy, hx, hy, r);
                let idx = (py * self.width + px) * 4;

                if sd >= 0.5 {
                    self.bgra[idx] = 0;
                    self.bgra[idx + 1] = 0;
                    self.bgra[idx + 2] = 0;
                    self.bgra[idx + 3] = 0;
                    continue;
                }

                let mut b = f32::from(self.bgra[idx]);
                let mut g = f32::from(self.bgra[idx + 1]);
                let mut red = f32::from(self.bgra[idx + 2]);

                if sd > -border_px - 0.5 {
                    let border_cov = (sd + border_px + 0.5).clamp(0.0, 1.0);
                    let a = border_cov * ba;
                    let inv = 1.0 - a;
                    b = f32::from(pal.edge.b) * a + b * inv;
                    g = f32::from(pal.edge.g) * a + g * inv;
                    red = f32::from(pal.edge.r) * a + red * inv;
                }

                let outer_cov = (0.5 - sd).clamp(0.0, 1.0);
                let out_a = (outer_cov * 255.0).round() as u8;
                if out_a == 255 {
                    self.bgra[idx] = b.clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 1] = g.clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 2] = red.clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 3] = 255;
                } else if out_a == 0 {
                    self.bgra[idx] = 0;
                    self.bgra[idx + 1] = 0;
                    self.bgra[idx + 2] = 0;
                    self.bgra[idx + 3] = 0;
                } else {
                    let pm = f32::from(out_a) / 255.0;
                    self.bgra[idx] = (b * pm).clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 1] = (g * pm).clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 2] = (red * pm).clamp(0.0, 255.0).round() as u8;
                    self.bgra[idx + 3] = out_a;
                }
            }
        }
    }
}

// ============================================================================
// 4. Windows Native Layered Popup (GDI ClearType, RAII, Reusable Hidden HWND)
// ============================================================================

#[cfg(all(windows, feature = "desktop"))]
mod win_imp {
    use super::*;
    use crate::tray_popup::{
        limit_for_work, position, was_just_dismissed_by_same_click, Popup, PopupOrigin,
        PopupPhase, PopupPoint, PopupWorkRect,
    };
    use std::cell::RefCell;
    use std::collections::hash_map::Entry;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::Instant;
    use tauri::Manager;
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM},
        Graphics::Gdi::{
            CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
            GetDC, GetMonitorInfoW, GetTextMetricsW, IntersectClipRect, MonitorFromPoint, ReleaseDC, RestoreDC,
            SaveDC, ScreenToClient, SelectObject, SetBkMode, SetTextColor, AC_SRC_ALPHA,
            AC_SRC_OVER, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, BLENDFUNCTION, CLEARTYPE_QUALITY,
            CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS, DT_CALCRECT,
            DT_LEFT, DT_NOPREFIX, DT_SINGLELINE,
            FF_DONTCARE, FW_MEDIUM, FW_NORMAL, FW_SEMIBOLD, HBITMAP, HDC, HFONT, HGDIOBJ,
            MONITORINFO, MONITOR_DEFAULTTONEAREST, OUT_DEFAULT_PRECIS, TEXTMETRICW,
            TRANSPARENT,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI},
            Input::KeyboardAndMouse::{
                GetAsyncKeyState, SetFocus, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_DOWN,
                VK_ESCAPE, VK_LBUTTON, VK_LEFT, VK_MBUTTON, VK_RBUTTON, VK_RETURN, VK_RIGHT,
                VK_SPACE, VK_UP,
            },
            WindowsAndMessaging::{
                AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DestroyWindow,
                GetCursorPos, GetForegroundWindow, GetWindowLongPtrW, GetWindowRect, KillTimer,
                LoadCursorW, RegisterClassExW, SetCursor, SetForegroundWindow, SetTimer,
                SetWindowLongPtrW, SetWindowPos, ShowWindow, UpdateLayeredWindow, ASFW_ANY,
                CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, HWND_TOPMOST, IDC_ARROW,
                IDC_HAND, SWP_NOMOVE, SWP_NOSIZE, SWP_SHOWWINDOW, SW_HIDE, ULW_ALPHA, WA_INACTIVE,
                WM_ACTIVATE, WM_DESTROY, WM_DPICHANGED, WM_KEYDOWN, WM_KILLFOCUS,
                WM_LBUTTONDOWN, WM_LBUTTONUP,
                WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCCREATE, WM_NCDESTROY, WM_SETCURSOR, WM_TIMER,
                WNDCLASSEXW, WS_CLIPSIBLINGS, WS_EX_LAYERED, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
                WS_POPUP,
            },
        },
    };

    const TIMER_NOTICE: usize = 1;
    const TIMER_DISMISS: usize = 2;
    const DISMISS_POLL_MS: u32 = 50;
    const WM_MOUSELEAVE: u32 = 0x02A3;
    const SCROLL_STEP_LOGICAL: f32 = ROW_H + ROW_GAP;
    const NOTICE_DURATION_MS: u32 = 2200;
    const CLASS_NAME: &str = "KatNativeTrayPopup\0";
    const WINDOW_TITLE: &str = "Kat 托盘菜单\0";

    // RAII GDI wrappers — guarantee zero GDI object leaks on every code path.
    struct ScreenDc(HDC);
    impl ScreenDc {
        fn get() -> Option<Self> {
            let dc = unsafe { GetDC(null_mut()) };
            (!dc.is_null()).then_some(Self(dc))
        }
    }
    impl Drop for ScreenDc {
        fn drop(&mut self) {
            unsafe {
                ReleaseDC(null_mut(), self.0);
            }
        }
    }

    struct MemDc(HDC);
    impl MemDc {
        fn create(compat: HDC) -> Option<Self> {
            let dc = unsafe { CreateCompatibleDC(compat) };
            (!dc.is_null()).then_some(Self(dc))
        }
    }
    impl Drop for MemDc {
        fn drop(&mut self) {
            unsafe {
                DeleteDC(self.0);
            }
        }
    }

    struct DibSection {
        hbmp: HBITMAP,
        bits: *mut u8,
        len: usize,
    }
    impl DibSection {
        fn create(dc: HDC, width: i32, height: i32) -> Option<Self> {
            if width <= 0 || height <= 0 {
                return None;
            }
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [Default::default(); 1],
            };
            let mut raw_bits: *mut c_void = null_mut();
            let hbmp = unsafe {
                CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut raw_bits, null_mut(), 0)
            };
            if hbmp.is_null() || raw_bits.is_null() {
                if !hbmp.is_null() {
                    unsafe {
                        DeleteObject(hbmp);
                    }
                }
                return None;
            }
            let len = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
            Some(Self {
                hbmp,
                bits: raw_bits.cast(),
                len,
            })
        }

        fn as_mut_slice(&mut self) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.bits, self.len) }
        }
    }
    impl Drop for DibSection {
        fn drop(&mut self) {
            unsafe {
                DeleteObject(self.hbmp);
            }
        }
    }

    struct OwnedFont(HFONT);
    impl OwnedFont {
        fn create(height_px: i32, weight: FontWeight, face: &str) -> Option<Self> {
            let face: Vec<u16> = face.encode_utf16().chain([0]).collect();
            let w = match weight {
                FontWeight::Regular => FW_NORMAL as i32,
                FontWeight::Medium => FW_MEDIUM as i32,
                FontWeight::SemiBold => FW_SEMIBOLD as i32,
            };
            let hf = unsafe {
                CreateFontW(
                    -height_px.max(8),
                    0,
                    0,
                    0,
                    w,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET as u32,
                    OUT_DEFAULT_PRECIS as u32,
                    CLIP_DEFAULT_PRECIS as u32,
                    CLEARTYPE_QUALITY as u32,
                    (DEFAULT_PITCH | FF_DONTCARE) as u32,
                    face.as_ptr(),
                )
            };
            (!hf.is_null()).then_some(Self(hf))
        }
    }
    impl Drop for OwnedFont {
        fn drop(&mut self) {
            unsafe {
                DeleteObject(self.0);
            }
        }
    }

    /// The fonts of one frame: created once per size, weight and face, deleted with it.
    struct Fonts {
        dc: HDC,
        made: std::cell::RefCell<HashMap<(i32, FontWeight, &'static str), (OwnedFont, TEXTMETRICW)>>,
    }
    impl Fonts {
        /// Runs `f` with the font selected and hands it the font's metrics.
        fn with<T>(&self, px: i32, weight: FontWeight, face: &'static str, f: impl FnOnce(&TEXTMETRICW) -> T) -> Option<T> {
            let (font, metrics) = {
                let mut made = self.made.borrow_mut();
                let (font, metrics) = match made.entry((px, weight, face)) {
                    Entry::Occupied(e) => e.into_mut(),
                    Entry::Vacant(v) => {
                        let font = OwnedFont::create(px, weight, face)?;
                        let _selected = SelectedObject::select(self.dc, font.0);
                        let mut metrics: TEXTMETRICW = unsafe { std::mem::zeroed() };
                        if unsafe { GetTextMetricsW(self.dc, &mut metrics) } == 0 {
                            return None;
                        }
                        v.insert((font, metrics))
                    }
                };
                (font.0, *metrics)
            };
            let _selected = SelectedObject::select(self.dc, font);
            Some(f(&metrics))
        }

        fn width(&self, px: i32, weight: FontWeight, text: &str) -> i32 {
            face_runs(text)
                .into_iter()
                .filter_map(|(face, run)| self.with(px, weight, face, |_| self.measure(run)))
                .sum()
        }

        /// The width of one run in the selected font.
        fn measure(&self, run: &str) -> i32 {
            let mut extent = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            self.draw(run, &mut extent, DT_CALCRECT);
            extent.right
        }

        fn draw(&self, run: &str, at: &mut RECT, flags: u32) {
            let wide: Vec<u16> = run.encode_utf16().collect();
            unsafe {
                DrawTextW(self.dc, wide.as_ptr(), wide.len() as i32, at, DT_LEFT | DT_SINGLELINE | DT_NOPREFIX | flags);
            }
        }
    }

    struct SelectedObject {
        dc: HDC,
        prev: HGDIOBJ,
    }
    impl SelectedObject {
        fn select(dc: HDC, obj: HGDIOBJ) -> Self {
            let prev = unsafe { SelectObject(dc, obj) };
            Self { dc, prev }
        }
    }
    impl Drop for SelectedObject {
        fn drop(&mut self) {
            if !self.prev.is_null() {
                unsafe {
                    SelectObject(self.dc, self.prev);
                }
            }
        }
    }

    #[inline]
    fn colorref(c: Color) -> u32 {
        u32::from(c.r) | (u32::from(c.g) << 8) | (u32::from(c.b) << 16)
    }

    #[inline]
    fn current_cursor_point() -> Option<PopupPoint> {
        let mut pt = POINT { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut pt) } != 0 {
            Some(PopupPoint {
                x: f64::from(pt.x),
                y: f64::from(pt.y),
            })
        } else {
            None
        }
    }

    struct PresentPlan {
        hwnd: HWND,
        layout: Layout,
        theme: Theme,
        scale: f64,
        phys: PopupSize,
        origin: PopupOrigin,
    }

    enum ActivateOutcome {
        None,
        Present(PresentPlan),
        CopyProxy {
            app: tauri::AppHandle,
            revision: String,
            id: String,
            notice_msg: &'static str,
        },
        Select {
            app: tauri::AppHandle,
            revision: String,
            id: String,
            hide_hwnd: Option<HWND>,
        },
    }

    enum KeyOutcome {
        None,
        Present(PresentPlan),
        Hide(HWND),
        Activate(ActivateOutcome),
    }

    struct NativePopupState {
        app: tauri::AppHandle,
        hwnd: HWND,
        visible: bool,
        tracking_leave: bool,
        revision: String,
        nodes: Vec<Node>,
        theme: Theme,
        busy: bool,
        path: Vec<String>,
        scroll_y: f32,
        hovered: Option<usize>,
        /// What the left button went down on; only a release there acts.
        pressed: Option<HitTarget>,
        notice: Option<String>,
        root_height: f32,
        anchor_point: PopupPoint,
        work: PopupWorkRect,
        scale: f64,
        epoch: u64,
        popup: Option<Popup>,
        layout: Option<Layout>,
        last_origin: PopupOrigin,
        initial_foreground: isize,
        last_auto_dismiss_at: Option<Instant>,
        last_auto_dismiss_cursor: Option<PopupPoint>,
    }

    thread_local! {
        static HOST_HWND: RefCell<HWND> = const { RefCell::new(null_mut()) };
        static CLASS_REGISTERED: RefCell<bool> = const { RefCell::new(false) };
    }

    fn monitor_info_at(point: PopupPoint) -> (PopupWorkRect, f64) {
        let pt = POINT {
            x: point.x.round() as i32,
            y: point.y.round() as i32,
        };
        let hmon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
        let mut work = PopupWorkRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1032,
        };
        let mut scale = 1.0_f64;
        if !hmon.is_null() {
            let mut mi: MONITORINFO = unsafe { std::mem::zeroed() };
            mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0 {
                let w = (mi.rcWork.right - mi.rcWork.left).max(1) as u32;
                let h = (mi.rcWork.bottom - mi.rcWork.top).max(1) as u32;
                work = PopupWorkRect {
                    x: mi.rcWork.left,
                    y: mi.rcWork.top,
                    width: w,
                    height: h,
                };
            }
            let mut dpi_x: u32 = 96;
            let mut dpi_y: u32 = 96;
            if unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) } == 0
                && dpi_x >= 48
            {
                scale = f64::from(dpi_x) / 96.0;
            }
        }
        (work, scale)
    }

    fn ensure_hwnd(app: &tauri::AppHandle) -> Option<HWND> {
        let existing = HOST_HWND.with(|h| *h.borrow());
        if !existing.is_null() {
            return Some(existing);
        }
        let hinst = unsafe { GetModuleHandleW(null()) };
        let class_w: Vec<u16> = CLASS_NAME.encode_utf16().collect();
        let registered = CLASS_REGISTERED.with(|r| *r.borrow());
        if !registered {
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW, // Explicitly NO CS_DROPSHADOW
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class_w.as_ptr(),
                hIconSm: null_mut(),
            };
            let atom = unsafe { RegisterClassExW(&wc) };
            if atom != 0 {
                CLASS_REGISTERED.with(|r| *r.borrow_mut() = true);
            }
        }

        let state = Box::new(RefCell::new(NativePopupState {
            app: app.clone(),
            hwnd: null_mut(),
            visible: false,
            tracking_leave: false,
            revision: String::new(),
            nodes: Vec::new(),
            theme: Theme::Dark,
            busy: false,
            path: Vec::new(),
            scroll_y: 0.0,
            hovered: None,
            pressed: None,
            notice: None,
            root_height: 0.0,
            anchor_point: PopupPoint { x: 0.0, y: 0.0 },
            work: PopupWorkRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1032,
            },
            scale: 1.0,
            epoch: 0,
            popup: None,
            layout: None,
            last_origin: PopupOrigin { x: 0, y: 0 },
            initial_foreground: 0,
            last_auto_dismiss_at: None,
            last_auto_dismiss_cursor: None,
        }));
        let raw_state = Box::into_raw(state);
        let title_w: Vec<u16> = WINDOW_TITLE.encode_utf16().collect();
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                class_w.as_ptr(),
                title_w.as_ptr(),
                WS_POPUP | WS_CLIPSIBLINGS,
                0,
                0,
                1,
                1,
                null_mut(),
                null_mut(),
                hinst,
                raw_state.cast(),
            )
        };
        if hwnd.is_null() {
            unsafe {
                drop(Box::from_raw(raw_state));
            }
            return None;
        }
        HOST_HWND.with(|h| *h.borrow_mut() = hwnd);
        Some(hwnd)
    }

    unsafe fn hide_hwnd(hwnd: HWND) {
        KillTimer(hwnd, TIMER_NOTICE);
        KillTimer(hwnd, TIMER_DISMISS);
        ShowWindow(hwnd, SW_HIDE);
    }

    fn render_and_commit(plan: &PresentPlan) {
        let Some(screen_dc) = ScreenDc::get() else {
            return;
        };
        let Some(mem_dc) = MemDc::create(screen_dc.0) else {
            return;
        };
        let Some(mut dib) =
            DibSection::create(mem_dc.0, plan.phys.width as i32, plan.phys.height as i32)
        else {
            return;
        };
        let _sel_bmp = SelectedObject::select(mem_dc.0, dib.hbmp);
        let s = plan.scale as f32;
        let layout = &plan.layout;

        // Stage 1: Pure Rust 4x SSAA / SDF vector graphics onto BGRA DIB
        {
            let mut canvas = Canvas::new(
                plan.phys.width as usize,
                plan.phys.height as usize,
                s,
                dib.as_mut_slice(),
            );
            canvas.draw_layout_shapes(layout, plan.theme);
        }

        // Stage 2: GDI ClearType text onto the same DIBSection. Every label is drawn run by run on
        // one baseline, that of the Chinese face, so names and figures line up across a row.
        let pal = Palette::for_theme(plan.theme);
        unsafe {
            SetBkMode(mem_dc.0, TRANSPARENT as i32);
        }
        let list_clip_rect = RECT {
            left: (layout.list_rect.x * s).floor() as i32,
            top: (layout.list_rect.y * s).floor() as i32,
            right: (layout.list_rect.right() * s).ceil() as i32,
            bottom: (layout.list_rect.bottom() * s).ceil() as i32,
        };
        {
            let fonts = Fonts { dc: mem_dc.0, made: Default::default() };
            for t in &layout.texts {
                let r_log = if t.in_list {
                    t.rect.offset_y(-layout.scroll_y)
                } else {
                    t.rect
                };
                if t.in_list
                    && (r_log.bottom() < layout.list_rect.y || r_log.y > layout.list_rect.bottom())
                {
                    continue;
                }
                let font_px = (t.size * s).round().max(8.0) as i32;
                let eff_color = if t.color.a < 255 {
                    t.color.over_opaque(pal.card)
                } else {
                    t.color
                };
                let saved = unsafe { SaveDC(mem_dc.0) };
                if t.in_list {
                    unsafe {
                        IntersectClipRect(
                            mem_dc.0,
                            list_clip_rect.left,
                            list_clip_rect.top,
                            list_clip_rect.right,
                            list_clip_rect.bottom,
                        );
                    }
                }
                unsafe {
                    SetTextColor(mem_dc.0, colorref(eff_color));
                }
                let left = (r_log.x * s).round() as i32;
                let right = (r_log.right() * s).round() as i32;
                let middle = ((r_log.y + r_log.h * 0.5) * s).round() as i32;
                let text = elide(&t.text, right - left, |text| fonts.width(font_px, t.weight, text));
                let runs: Vec<_> = face_runs(&text)
                    .into_iter()
                    .map(|(face, run)| (face, run, fonts.with(font_px, t.weight, face, |_| fonts.measure(run)).unwrap_or(0)))
                    .collect();
                let slack = right - left - runs.iter().map(|run| run.2).sum::<i32>();
                let mut x = left + match t.align {
                    TextAlign::Left => 0,
                    TextAlign::Center => slack / 2,
                    TextAlign::Right => slack,
                };
                let baseline = fonts
                    .with(font_px, t.weight, CJK_FACE, |m| middle - m.tmHeight / 2 + m.tmAscent)
                    .unwrap_or(middle);
                for (face, run, width) in runs {
                    fonts.with(font_px, t.weight, face, |m| {
                        let top = baseline - m.tmAscent;
                        fonts.draw(run, &mut RECT { left: x, top, right, bottom: top + m.tmHeight }, 0);
                    });
                    x += width;
                }
                if saved != 0 {
                    unsafe {
                        RestoreDC(mem_dc.0, saved);
                    }
                }
            }
        }

        // Stage 3: Restore alpha inside card, composite crisp 1px rounded border,
        // zero outside card (100% zero shadow), premultiply anti-aliased edge pixels.
        {
            let mut canvas = Canvas::new(
                plan.phys.width as usize,
                plan.phys.height as usize,
                s,
                dib.as_mut_slice(),
            );
            canvas.finalize_card_alpha_and_border(plan.theme);
        }

        let dst = POINT {
            x: plan.origin.x,
            y: plan.origin.y,
        };
        let size = SIZE {
            cx: plan.phys.width as i32,
            cy: plan.phys.height as i32,
        };
        let src = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        unsafe {
            UpdateLayeredWindow(
                plan.hwnd,
                screen_dc.0,
                &dst,
                &size,
                mem_dc.0,
                &src,
                0,
                &blend,
                ULW_ALPHA,
            );
        }
    }

    impl NativePopupState {
        /// Pure state update + layout calculation; never calls Win32 APIs so callers
        /// can drop their `RefMut` borrow before invoking `render_and_commit`.
        fn prepare_present(&mut self, reposition: bool) -> PresentPlan {
            let limit = limit_for_work(self.work, self.scale);
            let max_h_logical = (f64::from(limit.height) / self.scale) as f32;
            let (min_h, max_h) = if self.path.is_empty() {
                (0.0, max_h_logical)
            } else if self.root_height > 0.0 {
                let locked = self.root_height.min(max_h_logical);
                (locked, locked)
            } else {
                (0.0, max_h_logical)
            };
            let mut layout = Layout::compute(
                &self.nodes,
                &self.path,
                self.theme,
                self.busy,
                self.notice.as_deref(),
                self.hovered,
                self.scroll_y,
                min_h,
                max_h,
            );
            if self.hovered.is_some_and(|idx| idx >= layout.items.len()) {
                self.hovered = None;
                layout = Layout::compute(
                    &self.nodes,
                    &self.path,
                    self.theme,
                    self.busy,
                    self.notice.as_deref(),
                    None,
                    layout.scroll_y,
                    min_h,
                    max_h,
                );
            }
            self.scroll_y = layout.scroll_y;
            if self.path.is_empty() {
                self.root_height = layout.height;
            }
            let phys = layout.physical_size(self.scale);
            let origin = if reposition {
                let p = self.popup.as_ref().cloned().unwrap_or_else(|| {
                    Popup::new(
                        self.epoch,
                        PopupPhase::Visible,
                        self.anchor_point,
                        self.work,
                        self.scale,
                        phys,
                        Instant::now(),
                    )
                });
                let pos = position(&p, phys);
                self.last_origin = pos;
                pos
            } else {
                self.last_origin
            };
            let plan = PresentPlan {
                hwnd: self.hwnd,
                layout: layout.clone(),
                theme: self.theme,
                scale: self.scale,
                phys,
                origin,
            };
            self.layout = Some(layout);
            plan
        }

        /// Pure state transition to hidden; caller drops `RefMut` then calls `hide_hwnd`.
        fn hide_state(
            &mut self,
            auto_dismiss: bool,
            dismiss_cursor: Option<PopupPoint>,
            now: Instant,
        ) -> Option<HWND> {
            if !self.visible {
                return None;
            }
            self.visible = false;
            self.pressed = None;
            self.tracking_leave = false;
            self.hovered = None;
            self.notice = None;
            self.popup = None;
            self.initial_foreground = 0;
            if auto_dismiss {
                self.last_auto_dismiss_at = Some(now);
                self.last_auto_dismiss_cursor = dismiss_cursor;
            } else {
                self.last_auto_dismiss_at = None;
                self.last_auto_dismiss_cursor = None;
            }
            Some(self.hwnd)
        }

        fn go_back(&mut self) -> Option<PresentPlan> {
            if self.path.is_empty() {
                return None;
            }
            if self.path.len() == 2 && self.path[0] == "groups" {
                self.path.clear();
            } else {
                self.path.pop();
            }
            self.scroll_y = 0.0;
            self.hovered = None;
            Some(self.prepare_present(true))
        }

        /// A client pixel in layout units, taken at the pixel's centre: the
        /// drawing decides a shared edge the same way.
        fn layout_point(&self, x: i32, y: i32) -> (f32, f32) {
            let at = |v: i32| (v as f32 + 0.5) / self.scale as f32;
            (at(x), at(y))
        }

        fn point(&self, lparam: LPARAM) -> (f32, f32) {
            let at = |v: u32| i32::from((v & 0xFFFF) as i16);
            self.layout_point(at(lparam as u32), at(lparam as u32 >> 16))
        }

        /// The item under a mouse message's client position.
        fn target_at(&self, lparam: LPARAM) -> Option<(usize, HitTarget)> {
            let (x, y) = self.point(lparam);
            let layout = self.layout.as_ref()?;
            let idx = layout.hit_test(x, y)?;
            Some((idx, layout.items[idx].target.clone()))
        }

        fn activate_item(&mut self, idx: usize) -> ActivateOutcome {
            let Some(item) = self
                .layout
                .as_ref()
                .and_then(|l| l.items.get(idx))
                .cloned()
            else {
                return ActivateOutcome::None;
            };
            if !item.enabled {
                return ActivateOutcome::None;
            }
            match item.target {
                HitTarget::Back => match self.go_back() {
                    Some(plan) => ActivateOutcome::Present(plan),
                    None => ActivateOutcome::None,
                },
                HitTarget::OpenSubmenu(next_path) => {
                    self.path = next_path;
                    self.scroll_y = 0.0;
                    self.hovered = None;
                    ActivateOutcome::Present(self.prepare_present(true))
                }
                HitTarget::SelectItem {
                    id,
                    is_radio,
                    checked,
                } => {
                    if is_radio && checked {
                        return ActivateOutcome::None;
                    }
                    let app = self.app.clone();
                    let revision = self.revision.clone();
                    if let Some(notice_msg) = copy_notice_for_id(&id) {
                        return ActivateOutcome::CopyProxy {
                            app,
                            revision,
                            id,
                            notice_msg,
                        };
                    }
                    let hide_hwnd = self.hide_state(false, None, Instant::now());
                    ActivateOutcome::Select {
                        app,
                        revision,
                        id,
                        hide_hwnd,
                    }
                }
            }
        }
    }

    unsafe fn run_activate_outcome(
        hwnd: HWND,
        cell: &RefCell<NativePopupState>,
        outcome: ActivateOutcome,
    ) {
        match outcome {
            ActivateOutcome::None => {}
            ActivateOutcome::Present(plan) => render_and_commit(&plan),
            ActivateOutcome::CopyProxy {
                app,
                revision,
                id,
                notice_msg,
            } => match crate::desktop::tray_copy_proxy_native(&app, &revision, &id) {
                Ok(()) => {
                    let plan = if let Ok(mut st) = cell.try_borrow_mut() {
                        if st.visible {
                            st.notice = Some(notice_msg.to_owned());
                            Some(st.prepare_present(true))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(plan) = plan {
                        KillTimer(hwnd, TIMER_NOTICE);
                        SetTimer(hwnd, TIMER_NOTICE, NOTICE_DURATION_MS, None);
                        render_and_commit(&plan);
                    }
                }
                Err(e) => {
                    let to_hide = if let Ok(mut st) = cell.try_borrow_mut() {
                        st.hide_state(false, None, Instant::now())
                    } else {
                        None
                    };
                    if let Some(h) = to_hide {
                        hide_hwnd(h);
                    }
                    crate::desktop::tray_feedback(&app, e);
                }
            },
            ActivateOutcome::Select {
                app,
                revision,
                id,
                hide_hwnd: to_hide,
            } => {
                if let Some(h) = to_hide {
                    hide_hwnd(h);
                }
                crate::desktop::tray_select_native(&app, revision, id);
            }
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_NCCREATE {
            let cs = lparam as *const CREATESTRUCTW;
            if !cs.is_null() {
                let cell_ptr = (*cs).lpCreateParams as *const RefCell<NativePopupState>;
                if !cell_ptr.is_null() {
                    if let Ok(mut st) = (*cell_ptr).try_borrow_mut() {
                        st.hwnd = hwnd;
                    }
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, cell_ptr as isize);
                }
            }
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        let cell_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<NativePopupState>;
        if cell_ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        if msg == WM_NCDESTROY {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            HOST_HWND.with(|h| {
                if *h.borrow() == hwnd {
                    *h.borrow_mut() = null_mut();
                }
            });
            // All Win32 calls drop RefCell borrows beforehand, so try_borrow_mut succeeds;
            // guarding prevents UB even under unexpected OS re-entry during teardown.
            let can_drop = (*cell_ptr).try_borrow_mut().is_ok();
            if can_drop {
                drop(Box::from_raw(cell_ptr as *mut RefCell<NativePopupState>));
            }
            return 0;
        }

        let cell = &*cell_ptr;
        match msg {
            WM_MOUSEMOVE => {
                let (need_track, plan) = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    let need_track = if !st.tracking_leave {
                        st.tracking_leave = true;
                        true
                    } else {
                        false
                    };
                    let (x, y) = st.point(lparam);
                    let hit = st.layout.as_ref().and_then(|l| l.hit_test(x, y));
                    let plan = if hit != st.hovered {
                        st.hovered = hit;
                        Some(st.prepare_present(false))
                    } else {
                        None
                    };
                    (need_track, plan)
                };
                if need_track {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    TrackMouseEvent(&mut tme);
                }
                if let Some(plan) = plan {
                    render_and_commit(&plan);
                }
                0
            }
            WM_SETCURSOR => {
                let is_hovered = match cell.try_borrow() {
                    Ok(st) => st.hovered.is_some(),
                    Err(_) => return DefWindowProcW(hwnd, msg, wparam, lparam),
                };
                let cursor = if is_hovered { IDC_HAND } else { IDC_ARROW };
                SetCursor(LoadCursorW(null_mut(), cursor));
                1
            }
            WM_MOUSELEAVE => {
                let plan = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    st.tracking_leave = false;
                    if st.hovered.is_some() {
                        st.hovered = None;
                        Some(st.prepare_present(false))
                    } else {
                        None
                    }
                };
                if let Some(plan) = plan {
                    render_and_commit(&plan);
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = ((wparam as u32 >> 16) & 0xFFFF) as i16 as f32 / 120.0;
                let mut pt = POINT { x: 0, y: 0 };
                let has_cursor =
                    GetCursorPos(&mut pt) != 0 && ScreenToClient(hwnd, &mut pt) != 0;
                let plan = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    let next_scroll = st.layout.as_ref().and_then(|layout| {
                        if layout.max_scroll > 0.0 {
                            let next = (st.scroll_y - delta * SCROLL_STEP_LOGICAL)
                                .clamp(0.0, layout.max_scroll);
                            ((next - st.scroll_y).abs() > 0.1).then_some(next)
                        } else {
                            None
                        }
                    });
                    if let Some(next) = next_scroll {
                        st.scroll_y = next;
                        if has_cursor {
                            let (lx, ly) = st.layout_point(pt.x, pt.y);
                            if let Some(layout) = st.layout.as_mut() {
                                layout.scroll_y = next;
                                st.hovered = layout.hit_test(lx, ly);
                            }
                        }
                        Some(st.prepare_present(false))
                    } else {
                        None
                    }
                };
                if let Some(plan) = plan {
                    render_and_commit(&plan);
                }
                0
            }
            WM_LBUTTONDOWN => {
                let Ok(mut st) = cell.try_borrow_mut() else {
                    return DefWindowProcW(hwnd, msg, wparam, lparam);
                };
                st.pressed = st.target_at(lparam).map(|(_, target)| target);
                0
            }
            WM_LBUTTONUP => {
                let outcome = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    let pressed = st.pressed.take();
                    match st.target_at(lparam) {
                        Some((idx, target)) if pressed.as_ref() == Some(&target) => st.activate_item(idx),
                        _ => ActivateOutcome::None,
                    }
                };
                run_activate_outcome(hwnd, cell, outcome);
                0
            }
            WM_KEYDOWN => {
                let vk = wparam as u16;
                let outcome = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    if vk == VK_ESCAPE {
                        if !st.path.is_empty() {
                            match st.go_back() {
                                Some(plan) => KeyOutcome::Present(plan),
                                None => KeyOutcome::None,
                            }
                        } else {
                            match st.hide_state(false, None, Instant::now()) {
                                Some(h) => KeyOutcome::Hide(h),
                                None => KeyOutcome::None,
                            }
                        }
                    } else if vk == VK_LEFT {
                        if !st.path.is_empty() {
                            match st.go_back() {
                                Some(plan) => KeyOutcome::Present(plan),
                                None => KeyOutcome::None,
                            }
                        } else if let Some(cur) = st.hovered {
                            let can_left = st.layout.as_ref().is_some_and(|layout| {
                                layout.items.get(cur).is_some_and(|i| i.is_segment)
                                    && cur > 0
                                    && layout.items[cur - 1].is_segment
                                    && layout.items[cur - 1].enabled
                            });
                            if can_left {
                                st.hovered = Some(cur - 1);
                                KeyOutcome::Present(st.prepare_present(false))
                            } else {
                                KeyOutcome::None
                            }
                        } else {
                            KeyOutcome::None
                        }
                    } else if vk == VK_RIGHT {
                        if let Some(cur) = st.hovered {
                            let action = st.layout.as_ref().and_then(|l| {
                                let it = l.items.get(cur)?;
                                if matches!(it.target, HitTarget::OpenSubmenu(_)) {
                                    Some(1)
                                } else if it.is_segment
                                    && l.items
                                        .get(cur + 1)
                                        .is_some_and(|n| n.is_segment && n.enabled)
                                {
                                    Some(2)
                                } else {
                                    None
                                }
                            });
                            if action == Some(1) {
                                KeyOutcome::Activate(st.activate_item(cur))
                            } else if action == Some(2) {
                                st.hovered = Some(cur + 1);
                                KeyOutcome::Present(st.prepare_present(false))
                            } else {
                                KeyOutcome::None
                            }
                        } else {
                            KeyOutcome::None
                        }
                    } else if vk == VK_DOWN || vk == VK_UP {
                        let delta = if vk == VK_DOWN { 1 } else { -1 };
                        if let Some((next_h, next_s)) =
                            st.layout.as_ref().map(|l| l.step_focus(st.hovered, delta))
                        {
                            st.hovered = next_h;
                            st.scroll_y = next_s;
                            KeyOutcome::Present(st.prepare_present(false))
                        } else {
                            KeyOutcome::None
                        }
                    } else if vk == VK_RETURN || vk == VK_SPACE {
                        if let Some(cur) = st.hovered {
                            KeyOutcome::Activate(st.activate_item(cur))
                        } else {
                            KeyOutcome::None
                        }
                    } else {
                        KeyOutcome::None
                    }
                };
                match outcome {
                    KeyOutcome::None => {}
                    KeyOutcome::Present(plan) => render_and_commit(&plan),
                    KeyOutcome::Hide(h) => hide_hwnd(h),
                    KeyOutcome::Activate(act) => run_activate_outcome(hwnd, cell, act),
                }
                0
            }
            WM_ACTIVATE => {
                let active_state = (wparam as u32) & 0xFFFF;
                let cursor_pt = if active_state == WA_INACTIVE {
                    current_cursor_point()
                } else {
                    None
                };
                let to_hide = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    if active_state != WA_INACTIVE {
                        if let Some(p) = st.popup.as_mut() {
                            p.focus_seen = true;
                        }
                        st.initial_foreground = 0;
                        None
                    } else {
                        let now = Instant::now();
                        if st
                            .popup
                            .as_ref()
                            .is_some_and(|p| p.should_dismiss_on_blur(now))
                        {
                            st.hide_state(true, cursor_pt, now)
                        } else {
                            None
                        }
                    }
                };
                if let Some(h) = to_hide {
                    hide_hwnd(h);
                }
                0
            }
            WM_KILLFOCUS => {
                let cursor_pt = current_cursor_point();
                let to_hide = {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    let now = Instant::now();
                    if st
                        .popup
                        .as_ref()
                        .is_some_and(|p| p.should_dismiss_on_blur(now))
                    {
                        st.hide_state(true, cursor_pt, now)
                    } else {
                        None
                    }
                };
                if let Some(h) = to_hide {
                    hide_hwnd(h);
                }
                0
            }
            WM_TIMER => {
                if wparam == TIMER_NOTICE {
                    KillTimer(hwnd, TIMER_NOTICE);
                    let plan = {
                        let Ok(mut st) = cell.try_borrow_mut() else {
                            return 0;
                        };
                        if st.notice.take().is_some() && st.visible {
                            Some(st.prepare_present(true))
                        } else {
                            None
                        }
                    };
                    if let Some(plan) = plan {
                        render_and_commit(&plan);
                    }
                } else if wparam == TIMER_DISMISS {
                    let fg = GetForegroundWindow();
                    let is_fg = fg == hwnd;
                    let mut pt = POINT { x: 0, y: 0 };
                    let has_pt = GetCursorPos(&mut pt) != 0;
                    let mut rect: RECT = std::mem::zeroed();
                    let has_rect = GetWindowRect(hwnd, &mut rect) != 0;
                    let cursor_outside = has_pt
                        && has_rect
                        && (pt.x < rect.left
                            || pt.x >= rect.right
                            || pt.y < rect.top
                            || pt.y >= rect.bottom);
                    let mouse_down = ((GetAsyncKeyState(VK_LBUTTON as i32) as u16) & 0x8000) != 0
                        || ((GetAsyncKeyState(VK_RBUTTON as i32) as u16) & 0x8000) != 0
                        || ((GetAsyncKeyState(VK_MBUTTON as i32) as u16) & 0x8000) != 0;
                    let escape_down =
                        ((GetAsyncKeyState(VK_ESCAPE as i32) as u16) & 0x8000) != 0;
                    let cursor_pt = has_pt.then_some(PopupPoint {
                        x: f64::from(pt.x),
                        y: f64::from(pt.y),
                    });

                    let (to_hide, kill_only) = {
                        let Ok(mut st) = cell.try_borrow_mut() else {
                            return 0;
                        };
                        if !st.visible {
                            (None, true)
                        } else {
                            if is_fg {
                                if let Some(p) = st.popup.as_mut() {
                                    p.focus_seen = true;
                                }
                                st.initial_foreground = 0;
                            }
                            let fg_changed = st.initial_foreground != 0
                                && (fg as isize) != st.initial_foreground;
                            let now = Instant::now();
                            let should_dismiss = st.popup.as_ref().is_some_and(|p| {
                                p.should_dismiss_on_poll(
                                    now,
                                    is_fg,
                                    fg_changed,
                                    cursor_outside && mouse_down,
                                    escape_down,
                                )
                            });
                            if should_dismiss {
                                (st.hide_state(true, cursor_pt, now), false)
                            } else {
                                (None, false)
                            }
                        }
                    };
                    if let Some(h) = to_hide {
                        hide_hwnd(h);
                    } else if kill_only {
                        KillTimer(hwnd, TIMER_DISMISS);
                    } else {
                        // Expiry must not wait for the monitor's RPC or operation lock.
                        // Release the RefCell before scheduling a possible immediate repaint.
                        let app = cell.borrow().app.clone();
                        crate::desktop::refresh_tun_tray(&app, &app.state::<crate::desktop::Host>());
                    }
                }
                0
            }
            WM_DPICHANGED => {
                let dpi = (wparam as u32 & 0xFFFF) as f64;
                let plan = if dpi >= 48.0 {
                    let Ok(mut st) = cell.try_borrow_mut() else {
                        return DefWindowProcW(hwnd, msg, wparam, lparam);
                    };
                    if st.visible {
                        let new_scale = dpi / 96.0;
                        st.scale = new_scale;
                        if let Some(p) = st.popup.as_mut() {
                            p.scale = new_scale;
                            p.limit = limit_for_work(p.work, new_scale);
                        }
                        Some(st.prepare_present(true))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(plan) = plan {
                    render_and_commit(&plan);
                }
                0
            }
            WM_DESTROY => {
                KillTimer(hwnd, TIMER_NOTICE);
                KillTimer(hwnd, TIMER_DISMISS);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    /// Lightweight pre-creation of the hidden Win32 HWND on the UI thread (<1ms, zero WebView2).
    pub fn prewarm(app: &tauri::AppHandle) {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let _ = ensure_hwnd(&a);
        });
    }

    pub fn show(app: &tauri::AppHandle, rect: tauri::Rect, point: tauri::PhysicalPosition<f64>) {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let fallback_point = match (rect.position, rect.size) {
                (tauri::Position::Physical(p), tauri::Size::Physical(s))
                    if s.width > 0 && s.height > 0 && s.width <= 1024 && s.height <= 1024 =>
                {
                    Some(PopupPoint {
                        x: f64::from(p.x) + f64::from(s.width) * 0.5,
                        y: f64::from(p.y) + f64::from(s.height) * 0.5,
                    })
                }
                _ => None,
            };
            let cursor = if point.x.is_finite()
                && point.y.is_finite()
                && (point.x != 0.0 || point.y != 0.0)
            {
                PopupPoint {
                    x: point.x,
                    y: point.y,
                }
            } else if let Some(fb) = fallback_point {
                fb
            } else {
                PopupPoint { x: 0.0, y: 0.0 }
            };

            let Some(hwnd) = ensure_hwnd(&a) else {
                crate::desktop::tray_feedback(
                    &a,
                    crate::error::Error::new(
                        "TRAY_CREATE_FAILED",
                        "无法创建原生托盘菜单窗口，请在主窗口操作",
                    ),
                );
                return;
            };
            let cell_ptr =
                unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<NativePopupState>;
            if cell_ptr.is_null() {
                return;
            }
            let cell = unsafe { &*cell_ptr };

            // Second right-click toggle collapse (including same-click MouseDown auto-dismiss dedup).
            let now = Instant::now();
            enum ToggleCheck {
                Open,
                Close(Option<HWND>),
                Ignore,
            }
            let toggle = {
                let Ok(mut st) = cell.try_borrow_mut() else {
                    return;
                };
                if st.visible {
                    if st
                        .popup
                        .as_ref()
                        .is_some_and(|p| p.should_toggle_close_on_right_click(now))
                    {
                        ToggleCheck::Close(st.hide_state(false, None, now))
                    } else {
                        ToggleCheck::Ignore
                    }
                } else if was_just_dismissed_by_same_click(
                    st.last_auto_dismiss_at,
                    st.last_auto_dismiss_cursor,
                    cursor,
                    now,
                ) {
                    st.last_auto_dismiss_at = None;
                    st.last_auto_dismiss_cursor = None;
                    ToggleCheck::Ignore
                } else {
                    ToggleCheck::Open
                }
            };
            match toggle {
                ToggleCheck::Close(Some(h)) => {
                    unsafe {
                        hide_hwnd(h);
                    }
                    return;
                }
                ToggleCheck::Close(None) | ToggleCheck::Ignore => return,
                ToggleCheck::Open => {}
            }

            // Snapshot menu state in a minimal critical section; NEVER hold `tray_state`
            // across any Win32 SendMessage / ShowWindow / UpdateLayeredWindow call.
            let (revision, nodes, theme_str, busy) = {
                let host = a.state::<crate::desktop::Host>();
                let native_busy = host.tray_native_busy();
                let mut current = host.tray_state.lock().unwrap();
                current.native_busy(native_busy);
                (
                    current.revision().to_string(),
                    current.nodes(),
                    current.theme,
                    current.is_busy(),
                )
            };

            let (work, scale) = monitor_info_at(cursor);
            let resolved_theme = resolve_theme(theme_str);

            let plan = {
                let Ok(mut st) = cell.try_borrow_mut() else {
                    return;
                };
                st.epoch = st.epoch.wrapping_add(1);
                st.revision = revision;
                st.nodes = nodes;
                st.pressed = None;
                st.theme = resolved_theme;
                st.busy = busy;
                st.path.clear();
                st.scroll_y = 0.0;
                st.hovered = None;
                st.notice = None;
                st.root_height = 0.0;
                st.tracking_leave = false;
                st.anchor_point = cursor;
                st.work = work;
                st.scale = scale;
                st.visible = true;
                st.initial_foreground = 0;
                st.last_auto_dismiss_at = None;
                st.last_auto_dismiss_cursor = None;
                st.popup = Some(Popup::new(
                    st.epoch,
                    PopupPhase::Visible,
                    cursor,
                    work,
                    scale,
                    PopupSize {
                        width: (f64::from(POPUP_WIDTH_LOGICAL) * scale).round() as u32,
                        height: (400.0 * scale).round() as u32,
                    },
                    Instant::now(),
                ));
                st.prepare_present(true)
            };

            unsafe {
                KillTimer(hwnd, TIMER_NOTICE);
                KillTimer(hwnd, TIMER_DISMISS);
                render_and_commit(&plan);
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
                );
                SetForegroundWindow(hwnd);
                SetFocus(hwnd);
                let post_fg = GetForegroundWindow();
                if let Ok(mut st) = cell.try_borrow_mut() {
                    if st.visible {
                        if post_fg == hwnd {
                            if let Some(p) = st.popup.as_mut() {
                                p.focus_seen = true;
                            }
                            st.initial_foreground = 0;
                        } else {
                            st.initial_foreground = post_fg as isize;
                        }
                    }
                }
                SetTimer(hwnd, TIMER_DISMISS, DISMISS_POLL_MS, None);
            }
        });
    }

    /// Silently refresh an already-visible native tray popup (latency badges, mode/proxy/TUN
    /// switches, busy state, theme, and revision) while preserving the current submenu `path`
    /// and `scroll_y` (falling back to root only if the active `path` no longer exists).
    pub fn refresh_if_visible(app: &tauri::AppHandle) {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let hwnd = HOST_HWND.with(|h| *h.borrow());
            if hwnd.is_null() {
                return;
            }
            let cell_ptr =
                unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<NativePopupState>;
            if cell_ptr.is_null() {
                return;
            }
            let cell = unsafe { &*cell_ptr };
            let visible = cell.try_borrow().is_ok_and(|st| st.visible);
            if !visible {
                return;
            }

            let (revision, nodes, theme_str, busy) = {
                let host = a.state::<crate::desktop::Host>();
                let native_busy = host.tray_native_busy();
                let mut current = host.tray_state.lock().unwrap();
                current.native_busy(native_busy);
                (
                    current.revision().to_string(),
                    current.nodes(),
                    current.theme,
                    current.is_busy(),
                )
            };
            let resolved_theme = resolve_theme(theme_str);

            let plan = {
                let Ok(mut st) = cell.try_borrow_mut() else {
                    return;
                };
                if !st.visible {
                    return;
                }
                if st.revision == revision
                    && st.nodes == nodes
                    && st.theme == resolved_theme
                    && st.busy == busy
                {
                    return;
                }
                st.revision = revision;
                // Ids are positions. A new latency keeps the click in progress;
                // an id that now does something else drops it, and the keyboard's place with it.
                if !same_actions(&st.nodes, &nodes) {
                    st.pressed = None;
                    st.hovered = None;
                }
                st.nodes = nodes;
                st.theme = resolved_theme;
                st.busy = busy;
                if !st.path.is_empty() && find_panel(&st.nodes, &st.path).is_none() {
                    st.path.clear();
                    st.scroll_y = 0.0;
                    st.hovered = None;
                }
                st.prepare_present(true)
            };
            render_and_commit(&plan);
        });
    }

    pub fn hide(app: &tauri::AppHandle) {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let hwnd = HOST_HWND.with(|h| *h.borrow());
            if hwnd.is_null() {
                return;
            }
            let cell_ptr =
                unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const RefCell<NativePopupState>;
            if !cell_ptr.is_null() {
                let to_hide = unsafe { &*cell_ptr }
                    .try_borrow_mut()
                    .ok()
                    .and_then(|mut st| st.hide_state(false, None, Instant::now()));
                if let Some(h) = to_hide {
                    unsafe {
                        hide_hwnd(h);
                    }
                }
            }
            let _ = &a;
        });
    }

    pub fn destroy(app: &tauri::AppHandle) {
        let a = app.clone();
        let _ = app.run_on_main_thread(move || {
            let hwnd = HOST_HWND.with(|h| *h.borrow());
            if !hwnd.is_null() {
                unsafe {
                    DestroyWindow(hwnd);
                }
            }
            let _ = &a;
        });
    }
}

#[cfg(all(windows, feature = "desktop"))]
pub use win_imp::{destroy, hide, prewarm, refresh_if_visible, show};

// ============================================================================
// 5. Cross-Platform Unit Tests + Real-Pixel 2x PNG Self-Check Preview Export
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray_controls::{Group, Member, Snapshot};

    fn sample_snapshot() -> Snapshot {
        Snapshot {
            ready: true,
            busy: false,
            mode: "rule".into(),
            system_proxy: true,
            tun: false,
            tun_phase: None,
            proxy_ready: true,
            tun_ready: true,
            http_port: Some(7890),
            socks_port: Some(7891),
            mixed_port: Some(7890),
            groups: vec![
                Group {
                    name: "Proxy".into(),
                    label: "默认代理".into(),
                    kind: "select".into(),
                    fixed: None,
                    current: Some("hk-01".into()),
                    members: vec![
                        Member {
                            name: "hk-01".into(),
                            label: "香港 01 · IEPL".into(),
                            probe_ms: Some(42),
                            probe_error: false,
                        },
                        Member {
                            name: "jp-01".into(),
                            label: "日本东京 01".into(),
                            probe_ms: Some(218),
                            probe_error: false,
                        },
                        Member {
                            name: "us-01".into(),
                            label: "美国洛杉矶 01".into(),
                            probe_ms: Some(412),
                            probe_error: false,
                        },
                        Member {
                            name: "sg-01".into(),
                            label: "新加坡 01".into(),
                            probe_ms: Some(15),
                            probe_error: true,
                        },
                        Member {
                            name: "tw-01".into(),
                            label: "台湾台北 01".into(),
                            probe_ms: None,
                            probe_error: false,
                        },
                    ],
                },
                Group {
                    name: "AI".into(),
                    label: "AI 服务".into(),
                    kind: "select".into(),
                    fixed: None,
                    current: Some("us-ai".into()),
                    members: vec![Member {
                        name: "us-ai".into(),
                        label: "美国 02".into(),
                        probe_ms: Some(128),
                        probe_error: false,
                    }],
                },
            ],
        }
    }

    #[test]
    fn labels_split_into_the_windows_face_of_each_script() {
        const LATIN: &str = "Segoe UI";
        assert_eq!(face_runs("US \u{203A} DataWave"), [(LATIN, "US \u{203A} DataWave")]);
        assert_eq!(face_runs("系统代理"), [(CJK_FACE, "系统代理")]);
        assert_eq!(face_runs("香港 01"), [(CJK_FACE, "香港"), (LATIN, " 01")]);
        assert_eq!(face_runs("HK（04）"), [(LATIN, "HK"), (CJK_FACE, "（"), (LATIN, "04"), (CJK_FACE, "）")]);
        assert_eq!(face_runs("\u{1F1ED}\u{1F1F0} HK"), [(CJK_FACE, "\u{1F1ED}\u{1F1F0}"), (LATIN, " HK")]);
        assert_eq!(face_runs("\u{1F468}\u{200D}\u{1F4BB}a"), [(CJK_FACE, "\u{1F468}\u{200D}\u{1F4BB}"), (LATIN, "a")]);
        assert!(face_runs("").is_empty());
    }

    #[test]
    fn a_ticked_list_leaves_names_the_room_they_had() {
        let nodes = sample_snapshot().menu();
        let path = vec!["groups".to_owned(), "k3-group-0".to_owned()];
        let sub = Layout::compute(&nodes, &path, Theme::Light, false, None, None, 0.0, 0.0, 560.0);
        let name = sub.texts.iter().find(|t| t.in_list && t.align == TextAlign::Left).unwrap();
        assert!(name.rect.w >= 188.0, "{}", name.rect.w);
    }

    #[test]
    fn long_names_are_cut_at_the_end_between_whole_characters() {
        let width = |s: &str| s.chars().map(|c| if c < '\u{2190}' { 8 } else { 14 }).sum::<i32>();
        assert_eq!(elide("香港 01", 188, width), "香港 01");
        assert_eq!(elide("香港九龙联通高速专线节点01", 188, width), "香港九龙联通高速专线节点01");
        assert!(elide("香港联通中转专线01（流媒体）", 188, width).starts_with("香港联通中转专线01"));
        assert!(!elide(&"カ\u{3099}".repeat(9), 100, width).contains("カ\u{2026}"));
        // A flag is dropped whole, never cut into a letter; no room at all still ends.
        let flags = "\u{1F1ED}\u{1F1F0}".repeat(8);
        for room in 0..120 {
            let kept = elide(&flags, room, width);
            assert_eq!(kept.chars().filter(|c| *c != '\u{2026}').count() % 2, 0);
            assert!(width(&kept) <= room.max(8));
        }
    }

    #[test]
    fn busy_layout_retains_only_available_non_mutating_commands_and_guarded_quit() {
        let mut snap = sample_snapshot();
        snap.busy = true;
        let layout = |snap: &Snapshot, path: &[String]| {
            Layout::compute(&snap.menu(), path, Theme::Dark, true, None, None, 0.0, 0.0, 560.0)
        };
        let root = layout(&snap, &[]);
        let copy = vec!["copy-proxy".to_owned()];
        for wanted in ["show", "quit"] {
            assert!(root.items.iter().any(|item| item.enabled && matches!(
                &item.target, HitTarget::SelectItem { id, .. } if id == wanted)));
        }
        assert!(root.items.iter().any(|item| item.enabled && item.target == HitTarget::OpenSubmenu(copy.clone())));
        assert!(!root.items.iter().any(|item| item.enabled && matches!(
            &item.target, HitTarget::SelectItem { id, .. } if id != "show" && id != "quit")));
        let copies = |snap: &Snapshot| layout(snap, &copy).items.iter().filter(|item| item.enabled && matches!(
            &item.target, HitTarget::SelectItem { id, .. } if id.starts_with("k3-copy-"))).count();
        assert_eq!(copies(&snap), 3);
        snap.http_port = None;
        assert_eq!(copies(&snap), 0);
    }

    #[test]
    fn layout_structure_hit_test_navigation_and_copy_notice() {
        let snap = sample_snapshot();
        let nodes = snap.menu();
        let layout = Layout::compute(&nodes, &[], Theme::Dark, false, None, None, 0.0, 0.0, 560.0);
        assert_eq!(layout.width, POPUP_WIDTH_LOGICAL);
        assert!(layout.height > 280.0 && layout.height <= 560.0);

        // Mode 3-segment items exist and are horizontally ordered
        let segs: Vec<_> = layout.items.iter().filter(|i| i.is_segment).collect();
        assert_eq!(segs.len(), 3);
        assert!(segs[0].rect.x < segs[1].rect.x && segs[1].rect.x < segs[2].rect.x);

        // Hit-test middle segment ("全局")
        let hit_global = layout.hit_test(
            segs[1].rect.x + segs[1].rect.w * 0.5,
            segs[1].rect.y + segs[1].rect.h * 0.5,
        );
        assert!(hit_global.is_some());
        assert_eq!(
            layout.items[hit_global.unwrap()].target,
            HitTarget::SelectItem {
                id: "k3-mode-global".into(),
                is_radio: true,
                checked: false,
            }
        );

        // Copy notice texts
        assert_eq!(copy_notice_for_id("k3-copy-ps"), Some("已复制 PowerShell 命令"));
        assert_eq!(copy_notice_for_id("k3-copy-cmd"), Some("已复制 CMD 命令"));
        assert_eq!(copy_notice_for_id("k3-copy-bash"), Some("已复制 Bash 命令"));
        assert_eq!(copy_notice_for_id("k3-proxy"), None);

        // Drill into policy group -> latency badges & back button
        let sub_path = vec!["groups".to_owned(), "k3-group-0".to_owned()];
        let sub = Layout::compute(
            &nodes,
            &sub_path,
            Theme::Dark,
            false,
            None,
            Some(1),
            0.0,
            layout.height,
            560.0,
        );
        assert!(sub.height >= layout.height);
        assert_eq!(sub.items[0].target, HitTarget::Back);
        assert!(sub.texts.iter().any(|t| t.text == "42 ms"));
        assert!(sub.texts.iter().any(|t| t.text == "218 ms"));
        assert!(sub.texts.iter().any(|t| t.text == "超时"));
        assert!(sub.texts.iter().any(|t| t.text == "—"));

        // Notice banner always sits strictly below header (y >= OUTER_PAD + HEADER_H)
        let copy_path = vec!["copy-proxy".to_owned()];
        let with_notice = Layout::compute(
            &nodes,
            &copy_path,
            Theme::Dark,
            false,
            Some("已复制 PowerShell 命令"),
            None,
            0.0,
            0.0,
            560.0,
        );
        let notice_txt = with_notice
            .texts
            .iter()
            .find(|t| t.text == "已复制 PowerShell 命令")
            .expect("notice text present");
        assert!(notice_txt.rect.y >= OUTER_PAD + HEADER_H);
        assert!(with_notice.list_rect.y >= notice_txt.rect.bottom());
    }

    #[test]
    fn mode_selection_and_hover_are_distinct_and_toggles_have_no_selection_plate() {
        let nodes = sample_snapshot().menu();
        for theme in [Theme::Light, Theme::Dark] {
            let pal = Palette::for_theme(theme);
            let layout = Layout::compute(&nodes, &[], theme, false, None, Some(1), 0.0, 0.0, 560.0);
            let mut pixels = vec![0; (layout.width * layout.height * 4.0) as usize];
            Canvas::new(layout.width as usize, layout.height as usize, 1.0, &mut pixels).draw_layout_shapes(&layout, theme);
            let sample = |i: usize| {
                let r = layout.items[i].rect;
                let at = ((r.y + r.h / 2.0) as usize * layout.width as usize + (r.x + r.w / 2.0) as usize) * 4;
                Color::rgb(pixels[at + 2], pixels[at + 1], pixels[at])
            };
            let selected = sample(0);
            assert_eq!(selected, pal.selected);
            let focused = Layout::compute(&nodes, &[], theme, false, None, Some(0), 0.0, 0.0, 560.0);
            let cell = focused.items[0].rect;
            let thumb = RectF::new(cell.x + 3.0, cell.y + 3.0, cell.w - 6.0, cell.h - 6.0);
            assert_eq!(focused.hit_test(cell.x + 1.0, cell.y + cell.h * 0.5), Some(0));
            assert!(focused.shapes.iter().any(|s| matches!(s,
                ShapeDraw::RoundedRect { rect, radius, color, .. }
                    if *rect == thumb && *radius == 6.0 && *color == pal.selected
            )));
            assert!(focused.shapes.iter().any(|s| matches!(s,
                ShapeDraw::RoundedStroke { rect, radius, color, .. }
                    if *rect == thumb && *radius == 6.0 && *color == pal.solid
            )));
            assert!(selected.b.abs_diff(sample(1).b) >= 15 || selected.r.abs_diff(sample(1).r) >= 15);
            assert_eq!(sample(3), pal.card);
            assert_eq!(sample(4), pal.card);
            assert_eq!(layout.items[4].rect.y - layout.items[3].rect.bottom(), ROW_GAP);
        }
    }

    #[test]
    fn probe_text_is_legible_on_actual_hovered_and_selected_rows() {
        let luminance = |color: Color| {
            let channel = |v: u8| {
                let v = f64::from(v) / 255.0;
                if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
            };
            0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
        };
        let nodes = sample_snapshot().menu();
        for theme in [Theme::Light, Theme::Dark] {
            let pal = Palette::for_theme(theme);
            let path = vec!["groups".into(), "k3-group-0".into()];
            let layout = Layout::compute(&nodes, &path, theme, false, None, Some(2), 0.0, 0.0, 560.0);
            let mut pixels = vec![0; (layout.width * layout.height * 4.0) as usize];
            Canvas::new(layout.width as usize, layout.height as usize, 1.0, &mut pixels).draw_layout_shapes(&layout, theme);
            for item in &layout.items[1..=2] {
                let at = ((item.rect.y + ROW_H / 2.0) as usize * layout.width as usize + 240) * 4;
                let bg = luminance(Color::rgb(pixels[at+2], pixels[at+1], pixels[at]));
                for fg in [pal.ok, pal.mid, pal.latency_bad].map(luminance) {
                    assert!((fg.max(bg) + 0.05) / (fg.min(bg) + 0.05) >= 4.5);
                }
            }
        }
    }

    #[test]
    fn tray_exit_is_visible_with_five_groups_and_reachable_with_more() {
        for count in [4, 5, 6, 8] {
            let mut snap = sample_snapshot();
            snap.groups.resize(count, snap.groups[0].clone());
            let nodes = snap.menu();
            let layout = Layout::compute(&nodes, &[], Theme::Light, false, None, None, 0.0, 0.0, 560.0);
            assert_eq!(layout.max_scroll > 0.0, count > 5);
            let (index, scroll) = layout.step_focus(None, -1);
            let item = &layout.items[index.unwrap()];
            assert!(item.is_quit);
            assert!(item.rect.bottom() - scroll <= layout.list_rect.bottom());
            let scrolled = Layout::compute(&nodes, &[], Theme::Light, false, None, index, scroll, 0.0, 560.0);
            assert_eq!(scrolled.hit_test(80.0, item.rect.y + ROW_H / 2.0 - scroll), index);
        }
    }

    #[test]
    fn long_member_list_scrolls_and_keyboard_focus_tracks_viewport() {
        let mut snap = sample_snapshot();
        snap.groups[0].members = (0..40)
            .map(|i| Member {
                name: format!("n-{i}"),
                label: format!("Node #{i:02}"),
                probe_ms: Some(30 + i * 10),
                probe_error: false,
            })
            .collect();
        let nodes = snap.menu();
        let path = vec!["groups".to_owned(), "k3-group-0".to_owned()];
        let layout = Layout::compute(&nodes, &path, Theme::Dark, false, None, None, 0.0, 0.0, 560.0);
        assert_eq!(layout.height, 560.0);
        assert!(layout.max_scroll > 500.0);

        let thumb = layout.scroll_thumb().unwrap();
        let mid = layout.list_rect.y + layout.list_rect.h * 0.5;
        assert_eq!(layout.hit_test(thumb.x + 1.0, thumb.y + 4.0), None);
        assert_eq!(layout.hit_test(thumb.x + 1.0, mid), None);
        for scale in [1.0_f32, 1.25, 1.5, 1.75, 2.0] {
            let edge = (thumb.x * scale).floor() / scale;
            assert_eq!(layout.hit_test(edge, mid), None, "{scale}");
        }
        assert!((0..40).any(|dy| layout.hit_test(thumb.x - 8.0, mid + dy as f32).is_some()));

        let (last_idx, scroll_after) = layout.step_focus(None, -1);
        assert!(last_idx.is_some());
        assert!(scroll_after > 0.0);
    }

    #[test]
    fn refresh_keeps_a_click_unless_its_item_now_does_something_else() {
        let mut snap = sample_snapshot();
        let before = snap.menu();
        assert!(snap.groups[0].members.len() > 1);
        snap.groups[0].members[0].probe_ms = Some(987);
        let latency = snap.menu();
        assert_ne!(before, latency);
        assert!(same_actions(&before, &latency));
        snap.groups[0].members.swap(0, 1);
        assert!(!same_actions(&before, &snap.menu()));
    }

    #[test]
    fn zero_shadow_and_rounded_corner_alpha_are_exact() {
        let snap = sample_snapshot();
        let nodes = snap.menu();
        let scale = 2.0_f32;
        let layout = Layout::compute(&nodes, &[], Theme::Dark, false, None, None, 0.0, 0.0, 560.0);
        let phys = layout.physical_size(f64::from(scale));
        let mut bgra = vec![0u8; (phys.width * phys.height * 4) as usize];
        let mut canvas = Canvas::new(phys.width as usize, phys.height as usize, scale, &mut bgra);
        canvas.draw_layout_shapes(&layout, Theme::Dark);
        canvas.finalize_card_alpha_and_border(Theme::Dark);

        // Outer corner pixel (0, 0) must be strictly transparent (zero shadow)
        assert_eq!(&bgra[0..4], &[0, 0, 0, 0]);
        // Center pixel must be strictly opaque
        let mid_idx =
            ((phys.height as usize / 2) * phys.width as usize + phys.width as usize / 2) * 4;
        assert_eq!(bgra[mid_idx + 3], 255);
        // Top-center border pixel (w/2, 0) must be opaque
        let top_mid = (phys.width as usize / 2) * 4;
        assert_eq!(bgra[top_mid + 3], 255);
    }

    fn ascii_glyph_5x7(ch: char) -> [u8; 7] {
        match ch.to_ascii_uppercase() {
            'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
            'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
            'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
            'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
            'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
            'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
            'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
            'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
            'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
            'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
            'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
            'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
            'M' => [0x11, 0x1B, 0x15, 0x11, 0x11, 0x11, 0x11],
            'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
            'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
            'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
            'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
            'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
            'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
            'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
            'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
            'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
            'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
            'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
            'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
            'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
            '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
            '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
            '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
            '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
            '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
            '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
            '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
            '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
            '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
            '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
            '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
            '-' | '—' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
            '.' | '·' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
            _ => [0x00; 7],
        }
    }

    fn draw_preview_text(canvas: &mut Canvas<'_>, t: &TextDraw, list_rect: RectF, scroll_y: f32) {
        let r = if t.in_list {
            t.rect.offset_y(-scroll_y)
        } else {
            t.rect
        };
        let clip = t.in_list.then_some(list_rect);
        let cell = (t.size / 8.5).max(1.2);
        let step_ascii = cell * 6.0;
        let step_cjk = cell * 8.2;
        let total_w: f32 = t
            .text
            .chars()
            .map(|c| if c.is_ascii() { step_ascii } else { step_cjk })
            .sum();
        let draw_w = total_w.min(r.w);
        let mut x = match t.align {
            TextAlign::Left => r.x,
            TextAlign::Center => r.x + (r.w - draw_w) * 0.5,
            TextAlign::Right => r.right() - draw_w,
        };
        let glyph_h = cell * 7.0;
        let y0 = r.y + (r.h - glyph_h) * 0.5;
        for ch in t.text.chars() {
            let adv = if ch.is_ascii() { step_ascii } else { step_cjk };
            if x + adv > r.right() + 0.5 {
                break;
            }
            if ch.is_ascii() || ch == '—' || ch == '·' {
                let rows = ascii_glyph_5x7(ch);
                for (ry, bits) in rows.iter().enumerate() {
                    for rx in 0..5 {
                        if (bits >> (4 - rx)) & 1 != 0 {
                            canvas.fill_rounded_rect(
                                RectF::new(
                                    x + rx as f32 * cell,
                                    y0 + ry as f32 * cell,
                                    cell * 0.95,
                                    cell * 0.95,
                                ),
                                0.3,
                                t.color,
                                clip,
                            );
                        }
                    }
                }
            } else if !ch.is_whitespace() {
                canvas.fill_rounded_rect(
                    RectF::new(
                        x + cell * 0.5,
                        y0 + cell * 0.8,
                        step_cjk - cell * 1.4,
                        glyph_h - cell * 1.6,
                    ),
                    cell * 1.1,
                    t.color.with_alpha_scale(0.82),
                    clip,
                );
            }
            x += adv;
        }
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn adler32(data: &[u8]) -> u32 {
        let mut a = 1u32;
        let mut b = 0u32;
        for &byte in data {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    /// Pure-Rust zero-dependency standard RGBA PNG encoder (zlib stored blocks).
    fn encode_png_from_premul_bgra(width: u32, height: u32, bgra: &[u8]) -> Vec<u8> {
        let stride = (width as usize) * 4;
        let mut raw = Vec::with_capacity((stride + 1) * (height as usize));
        for y in 0..height as usize {
            raw.push(0); // filter type None
            for x in 0..width as usize {
                let i = (y * width as usize + x) * 4;
                let a = bgra[i + 3];
                if a == 0 {
                    raw.extend_from_slice(&[0, 0, 0, 0]);
                } else if a == 255 {
                    raw.extend_from_slice(&[bgra[i + 2], bgra[i + 1], bgra[i], 255]);
                } else {
                    let inv = 255.0 / f32::from(a);
                    let r = (f32::from(bgra[i + 2]) * inv).clamp(0.0, 255.0).round() as u8;
                    let g = (f32::from(bgra[i + 1]) * inv).clamp(0.0, 255.0).round() as u8;
                    let b = (f32::from(bgra[i]) * inv).clamp(0.0, 255.0).round() as u8;
                    raw.extend_from_slice(&[r, g, b, a]);
                }
            }
        }
        let mut zlib = Vec::with_capacity(raw.len() + 64);
        zlib.push(0x78);
        zlib.push(0x01);
        let mut pos = 0;
        while pos < raw.len() {
            let chunk_len = (raw.len() - pos).min(65535);
            let is_final = pos + chunk_len >= raw.len();
            zlib.push(if is_final { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            zlib.extend_from_slice(&len16.to_le_bytes());
            zlib.extend_from_slice(&(!len16).to_le_bytes());
            zlib.extend_from_slice(&raw[pos..pos + chunk_len]);
            pos += chunk_len;
        }
        zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

        let mut png = Vec::with_capacity(zlib.len() + 128);
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
        push_png_chunk(&mut png, b"IHDR", &ihdr);
        push_png_chunk(&mut png, b"IDAT", &zlib);
        push_png_chunk(&mut png, b"IEND", &[]);
        png
    }

    fn render_preview_png(
        nodes: &[Node],
        path: &[String],
        theme: Theme,
        notice: Option<&str>,
        hovered: Option<usize>,
        min_height: f32,
    ) -> (u32, u32, Vec<u8>) {
        let scale = 2.0_f32;
        let layout = Layout::compute(nodes, path, theme, false, notice, hovered, 0.0, min_height, 560.0);
        let phys = layout.physical_size(f64::from(scale));
        let mut bgra = vec![0u8; (phys.width * phys.height * 4) as usize];
        let mut canvas = Canvas::new(phys.width as usize, phys.height as usize, scale, &mut bgra);
        canvas.draw_layout_shapes(&layout, theme);
        for t in &layout.texts {
            draw_preview_text(&mut canvas, t, layout.list_rect, layout.scroll_y);
        }
        canvas.finalize_card_alpha_and_border(theme);
        let png = encode_png_from_premul_bgra(phys.width, phys.height, &bgra);
        (phys.width, phys.height, png)
    }

    #[test]
    fn export_native_tray_preview_pngs() {
        let snap = sample_snapshot();
        let nodes = snap.menu();
        let root_layout =
            Layout::compute(&nodes, &[], Theme::Dark, false, None, None, 0.0, 0.0, 560.0);

        let (w, h, dark_main) = render_preview_png(&nodes, &[], Theme::Dark, None, Some(5), 0.0);
        assert_eq!(w as f32, POPUP_WIDTH_LOGICAL * 2.0);
        assert!(h > 600);
        assert_eq!(&dark_main[0..8], b"\x89PNG\r\n\x1a\n");

        let Ok(dir) = std::env::var("KAT_NATIVE_TRAY_PREVIEW_DIR") else {
            return;
        };
        let out_dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&out_dir).expect("create preview dir");

        let (_, _, light_main) = render_preview_png(&nodes, &[], Theme::Light, None, Some(5), 0.0);
        let group_path = vec!["groups".to_owned(), "k3-group-0".to_owned()];
        let (_, _, dark_group) = render_preview_png(
            &nodes,
            &group_path,
            Theme::Dark,
            None,
            Some(2),
            root_layout.height,
        );
        let copy_path = vec!["copy-proxy".to_owned()];
        let (_, _, dark_copy) = render_preview_png(
            &nodes,
            &copy_path,
            Theme::Dark,
            Some("已复制 PowerShell 命令"),
            Some(1),
            root_layout.height,
        );

        std::fs::write(out_dir.join("native-tray-dark-main.png"), dark_main).unwrap();
        std::fs::write(out_dir.join("native-tray-light-main.png"), light_main).unwrap();
        std::fs::write(out_dir.join("native-tray-dark-group.png"), dark_group).unwrap();
        std::fs::write(out_dir.join("native-tray-dark-copy.png"), dark_copy).unwrap();
    }

    #[test]
    fn submenu_height_stays_locked_to_root_height() {
        let mut snap = sample_snapshot();
        snap.groups[0].members = (0..24)
            .map(|i| Member {
                name: format!("node-{i:02}"),
                label: format!("节点 #{i:02}"),
                probe_ms: Some(25 + i as u32),
                probe_error: false,
            })
            .collect();
        snap.groups[0].current = Some("node-00".into());
        let nodes = snap.menu();
        let root = Layout::compute(&nodes, &[], Theme::Dark, false, None, None, 0.0, 0.0, 560.0);
        let sub_path = vec!["groups".to_owned(), "k3-group-0".to_owned()];
        let locked = root.height.min(560.0);
        let sub = Layout::compute(
            &nodes,
            &sub_path,
            Theme::Dark,
            false,
            None,
            None,
            0.0,
            locked,
            locked,
        );
        assert_eq!(sub.width, root.width);
        assert_eq!(sub.height, locked);
        assert!(sub.max_scroll > 0.0);
    }
}

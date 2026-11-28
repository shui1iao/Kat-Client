//! Cross-DPI four-direction anchor positioning and blur-dismissal grace state
//! shared by the native Win32 tray popup and cross-platform geometry tests.
use std::time::{Duration, Instant};

pub const SHADOW_PAD_LOGICAL: f64 = 0.0;
pub const ANCHOR_GAP_LOGICAL: f64 = 4.0;
pub const BLUR_UNFOCUSED_GRACE: Duration = Duration::from_millis(150);
pub const DISMISS_POLL_DEBOUNCE: Duration = Duration::from_millis(180);
pub const RIGHT_CLICK_TOGGLE_DEBOUNCE: Duration = Duration::from_millis(220);
pub const RECENT_AUTO_DISMISS_WINDOW: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupPhase {
    Preparing,
    Visible,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PopupPoint {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupSize {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupWorkRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupOrigin {
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone)]
pub struct Popup {
    pub epoch: u64,
    pub phase: PopupPhase,
    pub focus_seen: bool,
    pub shown_at: Option<Instant>,
    pub point: PopupPoint,
    pub work: PopupWorkRect,
    pub scale: f64,
    pub client: PopupSize,
    pub limit: PopupSize,
}

pub fn limit_for_work(work: PopupWorkRect, scale: f64) -> PopupSize {
    PopupSize {
        width: ((360.0 * scale).round() as u32).max(1).min(work.width.max(1)),
        height: ((560.0 * scale).round() as u32)
            .max(1)
            .min(work.height.max(1)),
    }
}

impl Popup {
    pub fn new(
        epoch: u64,
        phase: PopupPhase,
        point: PopupPoint,
        work: PopupWorkRect,
        scale: f64,
        client: PopupSize,
        now: Instant,
    ) -> Self {
        let shown_at = (phase == PopupPhase::Visible).then_some(now);
        Self {
            epoch,
            phase,
            focus_seen: false,
            shown_at,
            point,
            work,
            scale,
            client,
            limit: limit_for_work(work, scale),
        }
    }

    /// Allow blur dismissal either once focus was explicitly observed OR after
    /// `BLUR_UNFOCUSED_GRACE` (handles Windows foreground-stealing prevention
    /// where activation/focus events may be suppressed).
    pub fn should_dismiss_on_blur(&self, now: Instant) -> bool {
        self.phase == PopupPhase::Visible
            && (self.focus_seen
                || self
                    .shown_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= BLUR_UNFOCUSED_GRACE))
    }

    /// Second right-click on the tray icon while visible collapses the popup after
    /// a short debounce window.
    pub fn should_toggle_close_on_right_click(&self, now: Instant) -> bool {
        self.phase == PopupPhase::Visible
            && self
                .shown_at
                .is_some_and(|t| now.saturating_duration_since(t) >= RIGHT_CLICK_TOGGLE_DEBOUNCE)
    }

    /// Fallback dismissal predicate evaluated by the lightweight 50ms Win32 timer
    /// so Windows foreground-lock failures (e.g. elevated window holds foreground)
    /// never leave the TOPMOST popup stuck on screen.
    pub fn should_dismiss_on_poll(
        &self,
        now: Instant,
        is_foreground: bool,
        foreground_changed_from_initial: bool,
        outside_mouse_down: bool,
        escape_down: bool,
    ) -> bool {
        if self.phase != PopupPhase::Visible {
            return false;
        }
        let elapsed = self
            .shown_at
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if elapsed < DISMISS_POLL_DEBOUNCE {
            return false;
        }
        if outside_mouse_down {
            return true;
        }
        if !is_foreground && (self.focus_seen || foreground_changed_from_initial || escape_down) {
            return true;
        }
        false
    }
}

/// Returns true if an external auto-dismiss occurred right before a tray right-click
/// `Up` event at approximately the same cursor location (same click closing the popup
/// on `Down` before `Up` arrives).
pub fn was_just_dismissed_by_same_click(
    dismissed_at: Option<Instant>,
    dismissed_cursor: Option<PopupPoint>,
    click_cursor: PopupPoint,
    now: Instant,
) -> bool {
    let (Some(at), Some(prev)) = (dismissed_at, dismissed_cursor) else {
        return false;
    };
    if now.saturating_duration_since(at) > RECENT_AUTO_DISMISS_WINDOW {
        return false;
    }
    let dx = click_cursor.x - prev.x;
    let dy = click_cursor.y - prev.y;
    (dx * dx + dy * dy) <= (48.0 * 48.0)
}

/// Compute native window origin so the visible tray card (with zero shadow pad)
/// anchors at the right-click cursor point with symmetric `ANCHOR_GAP_LOGICAL`
/// spacing for bottom, top, left-docked, and right-docked taskbars, clamped
/// strictly inside the monitor work area.
pub fn position(p: &Popup, size: PopupSize) -> PopupOrigin {
    let left = i64::from(p.work.x);
    let top = i64::from(p.work.y);
    let right = left + i64::from(p.work.width);
    let bottom = top + i64::from(p.work.height);
    let pad = (SHADOW_PAD_LOGICAL * p.scale).round() as i64;
    let gap = (ANCHOR_GAP_LOGICAL * p.scale).round() as i64;
    let w = i64::from(size.width);
    let h = i64::from(size.height);
    let vis_w = (w - 2 * pad).max(1);
    let vis_h = (h - 2 * pad).max(1);
    let cx = p.point.x.round() as i64;
    let cy = p.point.y.round() as i64;

    // Horizontal: symmetric `gap` for left-docked (`cx <= left`), right-docked (`cx >= right`),
    // and right/left flip near work-area edges.
    let (min_x, max_x) = if cx <= left && left + gap + vis_w <= right {
        (left + gap, (right - vis_w).max(left + gap))
    } else if cx >= right && right - gap - vis_w >= left {
        (left, right - gap - vis_w)
    } else {
        (left, (right - vis_w).max(left))
    };
    let vis_x = if cx <= left {
        cx + gap
    } else if cx >= right {
        cx - gap - vis_w
    } else if cx + gap + vis_w <= right {
        cx + gap
    } else if cx - gap - vis_w >= left {
        cx - gap - vis_w
    } else {
        cx
    };
    let clamped_vis_x = vis_x.clamp(min_x, max_x);

    // Vertical: prefer upward above cursor when cursor is in lower half or downward doesn't fit.
    let (min_y, max_y) = if cy <= top && top + gap + vis_h <= bottom {
        (top + gap, (bottom - vis_h).max(top + gap))
    } else if cy >= bottom && bottom - gap - vis_h >= top {
        (top, bottom - gap - vis_h)
    } else {
        (top, (bottom - vis_h).max(top))
    };
    let prefer_up =
        (cy - vis_h - gap >= top) && (cy + vis_h + gap > bottom || cy - top >= bottom - cy);
    let vis_y = if prefer_up {
        cy - gap - vis_h
    } else if cy + gap + vis_h <= bottom {
        cy + gap
    } else if cy - gap - vis_h >= top {
        cy - gap - vis_h
    } else {
        cy - vis_h
    };
    let clamped_vis_y = vis_y.clamp(min_y, max_y);

    PopupOrigin {
        x: (clamped_vis_x - pad) as i32,
        y: (clamped_vis_y - pad) as i32,
    }
}

/// Clamp window origin strictly inside `p.work` so the popup never overhangs
/// across a dual-DPI monitor seam.
pub fn anchor_within_work(p: &Popup, size: PopupSize) -> PopupOrigin {
    let raw = position(p, size);
    let left = i64::from(p.work.x);
    let top = i64::from(p.work.y);
    let max_x = (left + i64::from(p.work.width) - i64::from(size.width)).max(left);
    let max_y = (top + i64::from(p.work.height) - i64::from(size.height)).max(top);
    PopupOrigin {
        x: i64::from(raw.x).clamp(left, max_x) as i32,
        y: i64::from(raw.y).clamp(top, max_y) as i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_work() -> PopupWorkRect {
        PopupWorkRect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1032,
        }
    }

    #[test]
    fn left_right_top_and_bottom_taskbar_anchor_gap_is_symmetric() {
        assert_eq!(SHADOW_PAD_LOGICAL, 0.0);
        let now = Instant::now();
        let size = PopupSize {
            width: 288,
            height: 416,
        };
        // 1. Left-docked taskbar: work starts at x = 64, cursor inside taskbar at x = 32
        let p_left = Popup::new(
            1,
            PopupPhase::Visible,
            PopupPoint { x: 32.0, y: 800.0 },
            PopupWorkRect {
                x: 64,
                y: 0,
                width: 1856,
                height: 1080,
            },
            1.0,
            size,
            now,
        );
        let pos_left = position(&p_left, size);
        assert_eq!(pos_left.x, 68);

        // 2. Right-docked taskbar: work ends at x = 1856, cursor inside taskbar at x = 1890
        let p_right = Popup::new(
            2,
            PopupPhase::Visible,
            PopupPoint {
                x: 1890.0,
                y: 800.0,
            },
            PopupWorkRect {
                x: 0,
                y: 0,
                width: 1856,
                height: 1080,
            },
            1.0,
            size,
            now,
        );
        let pos_right = position(&p_right, size);
        assert_eq!(pos_right.x + 288, 1852);

        // 3. Bottom-docked taskbar: work ends at y = 1032, cursor at y = 1056
        let p_bottom = Popup::new(
            3,
            PopupPhase::Visible,
            PopupPoint {
                x: 1600.0,
                y: 1056.0,
            },
            sample_work(),
            1.0,
            size,
            now,
        );
        let pos_bottom = position(&p_bottom, size);
        assert_eq!(pos_bottom.y + 416, 1028);

        // 4. Top-docked taskbar: work starts at y = 48, cursor at y = 20
        let p_top = Popup::new(
            4,
            PopupPhase::Visible,
            PopupPoint { x: 1600.0, y: 20.0 },
            PopupWorkRect {
                x: 0,
                y: 48,
                width: 1920,
                height: 1032,
            },
            1.0,
            size,
            now,
        );
        let pos_top = position(&p_top, size);
        assert_eq!(pos_top.y, 52);
    }

    #[test]
    fn blur_dismisses_immediately_when_focused_or_after_grace() {
        let t0 = Instant::now();
        let mut p = Popup::new(
            1,
            PopupPhase::Visible,
            PopupPoint { x: 100.0, y: 100.0 },
            sample_work(),
            1.0,
            PopupSize {
                width: 288,
                height: 416,
            },
            t0,
        );
        assert!(!p.should_dismiss_on_blur(t0 + Duration::from_millis(50)));
        assert!(p.should_dismiss_on_blur(t0 + BLUR_UNFOCUSED_GRACE));

        p.shown_at = Some(t0);
        p.focus_seen = true;
        assert!(p.should_dismiss_on_blur(t0 + Duration::from_millis(10)));
    }

    #[test]
    fn dual_monitor_heterogeneous_work_and_scale_never_overhangs_seam() {
        let now = Instant::now();
        let secondary_work = PopupWorkRect {
            x: 1920,
            y: 0,
            width: 1600,
            height: 860,
        };
        let seam_point = PopupPoint {
            x: 1922.0,
            y: 845.0,
        };
        let size = PopupSize {
            width: 504, // 288 * 1.75
            height: 860,
        };
        let p = Popup::new(
            11,
            PopupPhase::Visible,
            seam_point,
            secondary_work,
            1.75,
            size,
            now,
        );
        assert_eq!(
            p.limit,
            PopupSize {
                width: 630,
                height: 860,
            }
        );
        let vis_pos = position(&p, size);
        assert!(vis_pos.x >= secondary_work.x);
        assert!(vis_pos.x + size.width as i32 <= secondary_work.x + secondary_work.width as i32);
        assert!(vis_pos.y >= secondary_work.y);
        assert!(vis_pos.y + size.height as i32 <= secondary_work.y + secondary_work.height as i32);

        let anchor = anchor_within_work(&p, size);
        assert!(anchor.x >= secondary_work.x);
        assert!(anchor.y >= secondary_work.y);
    }

    #[test]
    fn high_dpi_bottom_right_corner_scales_gap_and_stays_in_work_area() {
        let now = Instant::now();
        let work = PopupWorkRect {
            x: 0,
            y: 0,
            width: 3840,
            height: 2064,
        };
        let size = PopupSize {
            width: 576, // 288 * 2.0
            height: 840,
        };
        let p = Popup::new(
            2,
            PopupPhase::Visible,
            PopupPoint {
                x: 3790.0,
                y: 2100.0,
            },
            work,
            2.0,
            size,
            now,
        );
        let pos = position(&p, size);
        // gap = 4.0 * 2.0 = 8px
        assert_eq!(pos.y + size.height as i32, 2064 - 8);
        assert!(pos.x >= 0 && pos.x + size.width as i32 <= 3840);
    }

    #[test]
    fn poll_dismiss_handles_foreground_lock_outside_click_escape_and_toggle_debounce() {
        let t0 = Instant::now();
        let mut p = Popup::new(
            1,
            PopupPhase::Visible,
            PopupPoint { x: 1800.0, y: 1050.0 },
            sample_work(),
            1.0,
            PopupSize { width: 288, height: 416 },
            t0,
        );
        // Within 180ms debounce, even outside click is ignored.
        assert!(!p.should_dismiss_on_poll(t0 + Duration::from_millis(100), false, false, true, false));
        // After 180ms, foreground-locked (never focused) popup dismisses on outside click or Escape or fg change.
        let t1 = t0 + DISMISS_POLL_DEBOUNCE;
        assert!(!p.should_dismiss_on_poll(t1, false, false, false, false));
        assert!(p.should_dismiss_on_poll(t1, false, false, true, false));
        assert!(p.should_dismiss_on_poll(t1, false, false, false, true));
        assert!(p.should_dismiss_on_poll(t1, false, true, false, false));
        // Once focused, losing foreground immediately triggers dismiss after debounce.
        p.focus_seen = true;
        assert!(!p.should_dismiss_on_poll(t1, true, false, false, false));
        assert!(p.should_dismiss_on_poll(t1, false, false, false, false));
        // Right-click toggle debounce is 220ms.
        assert!(!p.should_toggle_close_on_right_click(t0 + Duration::from_millis(150)));
        assert!(p.should_toggle_close_on_right_click(t0 + RIGHT_CLICK_TOGGLE_DEBOUNCE));
        // Same-click auto-dismiss deduplication prevents immediate reopen on MouseUp.
        assert!(was_just_dismissed_by_same_click(
            Some(t1),
            Some(PopupPoint { x: 1800.0, y: 1050.0 }),
            PopupPoint { x: 1804.0, y: 1052.0 },
            t1 + Duration::from_millis(80),
        ));
        assert!(!was_just_dismissed_by_same_click(
            Some(t1),
            Some(PopupPoint { x: 500.0, y: 500.0 }),
            PopupPoint { x: 1800.0, y: 1050.0 },
            t1 + Duration::from_millis(80),
        ));
    }
}

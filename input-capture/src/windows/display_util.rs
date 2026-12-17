use windows::Win32::Foundation::RECT;

use crate::Position;

fn is_within_dp_region(point: (i32, i32), display: &RECT) -> bool {
    [
        Position::Left,
        Position::Right,
        Position::Top,
        Position::Bottom,
    ]
    .iter()
    .all(|&pos| is_within_dp_boundary(point, display, pos))
}

fn is_within_dp_boundary(point: (i32, i32), display: &RECT, pos: Position) -> bool {
    let (x, y) = point;
    match pos {
        Position::Left => display.left <= x,
        Position::Right => display.right > x,
        Position::Top => display.top <= y,
        Position::Bottom => display.bottom > y,
    }
}

/// returns whether the given position is within the display bounds with respect to the given
/// barrier position
///
/// # Arguments
///
/// * `x`:
/// * `y`:
/// * `displays`:
/// * `pos`:
///
/// returns: bool
///
fn in_bounds(point: (i32, i32), displays: &[RECT], pos: Position) -> bool {
    displays
        .iter()
        .any(|d| is_within_dp_boundary(point, d, pos))
}

fn in_display_region(point: (i32, i32), displays: &[RECT]) -> bool {
    displays.iter().any(|d| is_within_dp_region(point, d))
}

fn moved_across_boundary(
    prev_pos: (i32, i32),
    curr_pos: (i32, i32),
    displays: &[RECT],
    pos: Position,
) -> bool {
    /* was within bounds, but is not anymore */
    in_display_region(prev_pos, displays) && !in_bounds(curr_pos, displays, pos)
}

#[allow(dead_code)]
pub(crate) fn entered_barrier(
    prev_pos: (i32, i32),
    curr_pos: (i32, i32),
    displays: &[RECT],
) -> Option<Position> {
    entered_barrier_with_config(prev_pos, curr_pos, displays, 0, 0, 100)
}

fn within_active_edge_band(
    prev_pos: (i32, i32),
    displays: &[RECT],
    pos: Position,
    dead_zone_px: u32,
    range_start_pct: u8,
    range_end_pct: u8,
) -> bool {
    let Some(display) = displays.iter().find(|d| is_within_dp_region(prev_pos, d)) else {
        return false;
    };
    let start_pct = range_start_pct.min(100) as i64;
    let end_pct = range_end_pct.min(100) as i64;
    if start_pct >= end_pct {
        return false;
    }

    let dz = dead_zone_px as i64;
    match pos {
        Position::Left | Position::Right => {
            let height = (display.bottom - display.top) as i64;
            if height <= 0 {
                return false;
            }
            let top_margin = dz.max(height * start_pct / 100);
            let bottom_margin = dz.max(height * (100 - end_pct) / 100);
            let min_y = display.top as i64 + top_margin;
            let max_y = display.bottom as i64 - bottom_margin;
            let y = prev_pos.1 as i64;
            min_y < max_y && y >= min_y && y < max_y
        }
        Position::Top | Position::Bottom => {
            let width = (display.right - display.left) as i64;
            if width <= 0 {
                return false;
            }
            let left_margin = dz.max(width * start_pct / 100);
            let right_margin = dz.max(width * (100 - end_pct) / 100);
            let min_x = display.left as i64 + left_margin;
            let max_x = display.right as i64 - right_margin;
            let x = prev_pos.0 as i64;
            min_x < max_x && x >= min_x && x < max_x
        }
    }
}

pub(crate) fn entered_barrier_with_config(
    prev_pos: (i32, i32),
    curr_pos: (i32, i32),
    displays: &[RECT],
    dead_zone_px: u32,
    range_start_pct: u8,
    range_end_pct: u8,
) -> Option<Position> {
    [
        Position::Left,
        Position::Right,
        Position::Top,
        Position::Bottom,
    ]
    .into_iter()
    .find(|&pos| {
        moved_across_boundary(prev_pos, curr_pos, displays, pos)
            && within_active_edge_band(
                prev_pos,
                displays,
                pos,
                dead_zone_px,
                range_start_pct,
                range_end_pct,
            )
    })
}

///
/// clamp point to display bounds
///
/// # Arguments
///
/// * `prev_point`: coordinates, the cursor was before entering, within bounds of a display
/// * `entry_point`: point to clamp
///
/// returns: (i32, i32), the corrected entry point
///
pub(crate) fn clamp_to_display_bounds(
    display_regions: &[RECT],
    prev_point: (i32, i32),
    point: (i32, i32),
) -> (i32, i32) {
    /* find display where movement came from */
    let display = display_regions
        .iter()
        .find(|&d| is_within_dp_region(prev_point, d))
        .unwrap();

    /* clamp to bounds (inclusive) */
    let (x, y) = point;
    let (min_x, max_x) = (display.left, display.right - 1);
    let (min_y, max_y) = (display.top, display.bottom - 1);
    (x.clamp(min_x, max_x), y.clamp(min_y, max_y))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_1080p() -> Vec<RECT> {
        vec![RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        }]
    }

    #[test]
    fn middle_edge_crossing_triggers() {
        let displays = single_1080p();
        assert_eq!(
            entered_barrier_with_config((1919, 540), (1925, 540), &displays, 64, 0, 100),
            Some(Position::Right)
        );
        assert_eq!(
            entered_barrier_with_config((0, 540), (-5, 540), &displays, 64, 0, 100),
            Some(Position::Left)
        );
    }

    #[test]
    fn corner_dead_zone_ignores_top_and_bottom_corners() {
        let displays = single_1080p();
        // Top-right close button region (y=10 < 64)
        assert_eq!(
            entered_barrier_with_config((1919, 10), (1925, 10), &displays, 64, 0, 100),
            None
        );
        // Bottom-right system tray region (y=1060 >= 1080 - 64)
        assert_eq!(
            entered_barrier_with_config((1919, 1060), (1925, 1060), &displays, 64, 0, 100),
            None
        );
        // Top-left corner on Top edge (x=20 < 64)
        assert_eq!(
            entered_barrier_with_config((20, 0), (20, -4), &displays, 64, 0, 100),
            None
        );
    }

    #[test]
    fn custom_edge_range_restricts_active_band() {
        let displays = single_1080p();
        // Only 25%..75% of 1080px height => [270, 810)
        assert_eq!(
            entered_barrier_with_config((1919, 200), (1925, 200), &displays, 0, 25, 75),
            None
        );
        assert_eq!(
            entered_barrier_with_config((1919, 500), (1925, 500), &displays, 0, 25, 75),
            Some(Position::Right)
        );
        assert_eq!(
            entered_barrier_with_config((1919, 850), (1925, 850), &displays, 0, 25, 75),
            None
        );
    }
}

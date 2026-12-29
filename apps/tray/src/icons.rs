// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The tray icons, drawn from distances to simple shapes, so they are sharp at any size and
//! need no image files.
//!
//! - Each state has its own shape, because colour alone is lost on macOS, whose menu bar draws
//!   icons in one colour, and on people who cannot tell the colours apart.
//! - Quiet states are outlines; the two that want attention are filled, with the sign cut out.
//! - Each colour has a contrast of at least 3:1 on dark and on light panels, since a tray
//!   program cannot ask which one it is on.

use crate::model::IconState;

type Point = (f32, f32);

/// Shapes are laid out on a grid of this many units, whatever the size in pixels.
const GRID: f32 = 16.0;
const CENTRE: Point = (8.0, 8.0);
const STROKE: f32 = 0.95;

/// How an icon is coloured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ink {
    /// The state's own colour.
    Colour,
    /// Black, for a macOS template image: the system uses only its opacity.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    Template,
}

/// `state` as `size` rows of `size` RGBA pixels, not premultiplied.
pub fn rgba(state: IconState, size: u32, ink: Ink) -> Vec<u8> {
    let [r, g, b] = match ink {
        Ink::Colour => colour(state),
        Ink::Template => [0, 0, 0],
    };
    let unit = GRID / size as f32;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let point = ((x as f32 + 0.5) * unit, (y as f32 + 0.5) * unit);
            // The distance in pixels from the edge gives the share of the pixel covered.
            let cover = (0.5 - distance(state, point) / unit).clamp(0.0, 1.0);
            pixels.extend([r, g, b, (cover * 255.0).round() as u8]);
        }
    }
    pixels
}

fn colour(state: IconState) -> [u8; 3] {
    match state {
        IconState::Synced => [0x1f, 0x93, 0x54],
        IconState::Syncing => [0x3b, 0x7d, 0xe0],
        IconState::Paused | IconState::Off => [0x7c, 0x82, 0x8f],
        IconState::NeedsYou => [0xb8, 0x74, 0x00],
        IconState::Broken => [0xe0, 0x3e, 0x3e],
    }
}

/// The distance from `p` to the edge of the state's shape, negative inside, in grid units.
fn distance(state: IconState, p: Point) -> f32 {
    match state {
        // A ring with a tick.
        IconState::Synced => ring(p, 6.0)
            .min(line(p, (5.2, 8.2), (7.2, 10.2), STROKE))
            .min(line(p, (7.2, 10.2), (10.9, 6.0), STROKE)),
        // Two arrows that chase each other round.
        IconState::Syncing => arrow(p).min(arrow((GRID - p.0, GRID - p.1))),
        // Two bars.
        IconState::Paused => bar(p, 4.8).min(bar(p, 11.2)),
        // A triangle with an exclamation mark cut out.
        IconState::NeedsYou => {
            let sign = line(p, (8.0, 6.0), (8.0, 9.2), 0.95).min(length(p, (8.0, 12.0)) - 1.1);
            triangle(p, (8.0, 2.6), (14.1, 13.4), (1.9, 13.4), 1.1).max(-sign)
        }
        // A disc with a cross cut out.
        IconState::Broken => {
            let cross = line(p, (5.6, 5.6), (10.4, 10.4), STROKE).min(line(
                p,
                (10.4, 5.6),
                (5.6, 10.4),
                STROKE,
            ));
            (length(p, CENTRE) - 7.0).max(-cross)
        }
        // A ring with a line through it.
        IconState::Off => ring(p, 6.0).min(line(p, (3.8, 12.2), (12.2, 3.8), STROKE)),
    }
}

/// The upper arrow of the pair: an arc from the left over the top, and its head on the right.
fn arrow(p: Point) -> f32 {
    const RADIUS: f32 = 5.6;
    let (x, y) = (p.0 - CENTRE.0, p.1 - CENTRE.1);
    // Clockwise from the left, in radians.
    let angle = y.atan2(x) + std::f32::consts::PI;
    let (start, end) = (0.12, 2.25);
    let at = |angle: f32| {
        (
            CENTRE.0 - RADIUS * angle.cos(),
            CENTRE.1 - RADIUS * angle.sin(),
        )
    };
    let arc = if (start..=end).contains(&angle) {
        ring(p, RADIUS)
    } else {
        length(p, at(start)).min(length(p, at(end))) - STROKE
    };
    arc.min(triangle(p, (9.6, 6.6), (14.2, 2.0), (14.2, 6.6), 0.4))
}

fn ring(p: Point, radius: f32) -> f32 {
    (length(p, CENTRE) - radius).abs() - STROKE
}

fn bar(p: Point, x: f32) -> f32 {
    line(p, (x, 3.9), (x, 12.1), 1.9)
}

fn length(p: Point, from: Point) -> f32 {
    (p.0 - from.0).hypot(p.1 - from.1)
}

/// A line from `a` to `b` with round ends, `half` wide on each side.
fn line(p: Point, a: Point, b: Point, half: f32) -> f32 {
    let (px, py) = (p.0 - a.0, p.1 - a.1);
    let (bx, by) = (b.0 - a.0, b.1 - a.1);
    let along = ((px * bx + py * by) / (bx * bx + by * by)).clamp(0.0, 1.0);
    (px - bx * along).hypot(py - by * along) - half
}

/// The triangle of three clockwise corners, with its corners rounded outwards by `round`.
fn triangle(p: Point, a: Point, b: Point, c: Point, round: f32) -> f32 {
    let edges = [(a, b), (b, c), (c, a)];
    let inside = edges
        .iter()
        .all(|(a, b)| (b.0 - a.0) * (p.1 - a.1) - (b.1 - a.1) * (p.0 - a.0) >= 0.0);
    let edge = edges
        .iter()
        .map(|&(a, b)| line(p, a, b, 0.0))
        .fold(f32::INFINITY, f32::min);
    if inside { -edge - round } else { edge - round }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [IconState; 6] = [
        IconState::Synced,
        IconState::Syncing,
        IconState::Paused,
        IconState::NeedsYou,
        IconState::Broken,
        IconState::Off,
    ];

    #[test]
    fn every_state_differs_in_shape_at_the_smallest_size() {
        let shape = |state| -> Vec<u8> {
            let pixels = rgba(state, 16, Ink::Template);
            pixels
                .as_chunks::<4>()
                .0
                .iter()
                .map(|pixel| pixel[3])
                .collect()
        };
        for (n, &a) in ALL.iter().enumerate() {
            let corner = shape(a)[0];
            assert_eq!(corner, 0, "{a:?} is cut off by the icon's edge");
            for &b in &ALL[..n] {
                let different = shape(a)
                    .iter()
                    .zip(shape(b))
                    .filter(|(a, b)| a.abs_diff(*b) > 127)
                    .count();
                assert!(different >= 15, "{a:?} and {b:?}: {different} pixels");
            }
        }
    }

    #[test]
    fn every_colour_reads_on_dark_and_light_panels() {
        fn luminance([r, g, b]: [u8; 3]) -> f64 {
            let linear = |channel: u8| {
                let c = f64::from(channel) / 255.0;
                if c <= 0.04045 {
                    c / 12.92
                } else {
                    ((c + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
        }
        for state in ALL {
            for panel in [[0x1e, 0x1e, 0x22], [0xf6, 0xf7, 0xf9]] {
                let (a, b) = (luminance(colour(state)), luminance(panel));
                let contrast = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(contrast >= 3.0, "{state:?} on {panel:?}: {contrast:.2}");
            }
        }
    }
}

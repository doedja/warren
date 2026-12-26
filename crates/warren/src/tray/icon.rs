//! The icon: a rabbit, since a warren is where they live. Drawn at whatever
//! size a system asks for.

use super::menu::Look;

const EAR: f32 = 0.085;
const LINE: f32 = 0.085;
const BADGE: (f32, f32, f32) = (0.80, 0.80, 0.19);

fn circle(x: f32, y: f32, (cx, cy, r): (f32, f32, f32)) -> f32 {
    (x - cx).hypot(y - cy) - r
}

/// Distance to a thick line.
fn capsule(x: f32, y: f32, from: (f32, f32), to: (f32, f32), r: f32) -> f32 {
    let (dx, dy) = (to.0 - from.0, to.1 - from.1);
    let along = ((x - from.0) * dx + (y - from.1) * dy) / (dx * dx + dy * dy);
    let along = along.clamp(0.0, 1.0);
    (x - from.0 - along * dx).hypot(y - from.1 - along * dy) - r
}

/// Distance to the rabbit's edge in a 1 by 1 square, negative inside.
fn rabbit(x: f32, y: f32) -> f32 {
    circle(x, y, (0.5, 0.68, 0.275))
        .min(capsule(x, y, (0.39, 0.50), (0.30, 0.13), EAR))
        .min(capsule(x, y, (0.61, 0.50), (0.70, 0.13), EAR))
}

/// `size` by `size` pixels of red, green, blue and opacity. In one color for
/// systems that tint icons themselves.
pub fn draw(look: Look, size: usize, tinted: bool) -> Vec<[u8; 4]> {
    let (body, badge) = match (tinted, look) {
        (true, _) => ([0; 3], [0; 3]),
        (_, Look::Off | Look::Busy) => ([0x8b, 0x93, 0xa1], [0; 3]),
        (_, Look::On | Look::Exit) => ([0x3b, 0x82, 0xf6], [0x22, 0xc5, 0x5e]),
    };
    let pixel = 1.0 / size as f32;
    // How much of a pixel an edge at this distance covers.
    let cover = |distance: f32| (0.5 - distance / pixel).clamp(0.0, 1.0);
    let each = (0..size * size).map(|at| {
        let x = (at % size) as f32 * pixel + pixel / 2.0;
        let y = (at / size) as f32 * pixel + pixel / 2.0;
        let shape = rabbit(x, y);
        let outline = (shape + LINE / 2.0).abs() - LINE / 2.0;
        let eyes = circle(x, y, (0.40, 0.65, 0.045)).min(circle(x, y, (0.60, 0.65, 0.045)));
        let filled = shape.max(-eyes);
        let mut color = body;
        let opacity = match look {
            Look::Off => cover(outline),
            Look::Busy => cover(outline).max(cover(shape) * 0.45),
            Look::On => cover(filled),
            Look::Exit => {
                let spot = circle(x, y, BADGE);
                if cover(spot) > 0.0 {
                    color = badge;
                }
                // A gap around it keeps the two apart.
                cover(filled.max(0.07 - spot)).max(cover(spot))
            }
        };
        let [r, g, b] = color;
        [r, g, b, (opacity * 255.0).round() as u8]
    });
    each.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_differ_and_have_clear_corners() {
        let looks = [Look::Off, Look::Busy, Look::On, Look::Exit];
        let drawn = looks.map(|look| draw(look, 22, true));
        for (n, icon) in drawn.iter().enumerate() {
            assert_eq!(icon.len(), 22 * 22);
            assert_eq!((icon[0][3], icon[21][3]), (0, 0));
            assert!(icon.iter().any(|p| p[3] == 255));
            assert!(!drawn[n + 1..].contains(icon));
        }
    }
}

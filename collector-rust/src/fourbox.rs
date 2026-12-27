//! Native egui::Painter renderer for PatchKeep's four-box isometric color cubes
//! and 3D orbit spinner.

use eframe::egui::{self, Color32, Pos2, Rect, Shape, Stroke};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    Paper,
    Pine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoxColor {
    Paper,
    Forest,
    Lime,
    Amber,
    Crimson,
    Slate,
}

#[derive(Debug, Clone, Copy)]
pub struct BoxSpec {
    pub color: BoxColor,
    pub height: f32, // 0.0..=1.0
    pub bump: f32,   // 0.0..=1.0
}

impl BoxSpec {
    pub const fn new(color: BoxColor, height: f32, bump: f32) -> Self {
        Self { color, height, bump }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FourBoxSpec {
    pub back: BoxSpec,
    pub left: BoxSpec,
    pub right: BoxSpec,
    pub front: BoxSpec,
}

impl FourBoxSpec {
    pub const fn crown() -> Self {
        Self {
            back: BoxSpec::new(BoxColor::Paper, 0.5, 0.0),
            left: BoxSpec::new(BoxColor::Paper, 0.5, 0.0),
            right: BoxSpec::new(BoxColor::Lime, 0.5, 0.0),
            front: BoxSpec::new(BoxColor::Paper, 0.5, 0.0),
        }
    }

    pub const fn ready(selected: bool) -> Self {
        Self {
            back: BoxSpec::new(BoxColor::Forest, 0.52, 0.0),
            left: BoxSpec::new(BoxColor::Forest, 0.52, 0.0),
            right: BoxSpec::new(
                if selected { BoxColor::Lime } else { BoxColor::Paper },
                0.55,
                if selected { 0.35 } else { 0.0 },
            ),
            front: BoxSpec::new(BoxColor::Forest, 0.52, 0.0),
        }
    }

    pub const fn waiting(selected: bool) -> Self {
        Self {
            back: BoxSpec::new(BoxColor::Amber, 0.55, 0.0),
            left: BoxSpec::new(
                if selected { BoxColor::Lime } else { BoxColor::Paper },
                0.48,
                0.0,
            ),
            right: BoxSpec::new(BoxColor::Amber, 0.5, if selected { 0.35 } else { 0.0 }),
            front: BoxSpec::new(
                if selected { BoxColor::Forest } else { BoxColor::Slate },
                0.48,
                0.0,
            ),
        }
    }

    pub const fn critical() -> Self {
        Self {
            back: BoxSpec::new(BoxColor::Forest, 0.45, 0.0),
            left: BoxSpec::new(BoxColor::Paper, 0.45, 0.0),
            right: BoxSpec::new(BoxColor::Crimson, 0.85, 0.55),
            front: BoxSpec::new(BoxColor::Forest, 0.45, 0.0),
        }
    }
}

/// Returns (top, left, right, stroke) face colors matching the shared palette.
fn palette(color: BoxColor, surface: Surface) -> (Color32, Color32, Color32, Color32) {
    let stroke = match surface {
        Surface::Paper => Color32::from_rgb(20, 46, 36),
        Surface::Pine => Color32::from_rgb(10, 24, 19),
    };
    let (t, l, r) = match (color, surface) {
        (BoxColor::Paper, Surface::Paper) => (
            Color32::from_rgb(252, 253, 250),
            Color32::from_rgb(228, 234, 226),
            Color32::from_rgb(198, 209, 198),
        ),
        (BoxColor::Paper, Surface::Pine) => (
            Color32::from_rgb(240, 245, 238),
            Color32::from_rgb(204, 217, 205),
            Color32::from_rgb(163, 182, 168),
        ),
        (BoxColor::Forest, _) => (
            Color32::from_rgb(46, 115, 86),
            Color32::from_rgb(23, 71, 53),
            Color32::from_rgb(15, 48, 36),
        ),
        (BoxColor::Lime, _) => (
            Color32::from_rgb(227, 248, 152),
            Color32::from_rgb(215, 243, 129),
            Color32::from_rgb(166, 204, 78),
        ),
        (BoxColor::Amber, _) => (
            Color32::from_rgb(244, 193, 102),
            Color32::from_rgb(214, 145, 42),
            Color32::from_rgb(152, 92, 17),
        ),
        (BoxColor::Crimson, _) => (
            Color32::from_rgb(235, 114, 108),
            Color32::from_rgb(189, 54, 48),
            Color32::from_rgb(134, 30, 26),
        ),
        (BoxColor::Slate, _) => (
            Color32::from_rgb(171, 185, 178),
            Color32::from_rgb(126, 145, 136),
            Color32::from_rgb(90, 109, 100),
        ),
    };
    (t, l, r, stroke)
}

fn iso(rect: Rect, u: f32, v: f32, z: f32) -> Pos2 {
    let s = rect.width().min(rect.height()) / 96.0;
    let cx = rect.center().x;
    let base_y = rect.top() + 56.0 * s;
    Pos2::new(cx + (u - v) * s, base_y + 0.5 * (u + v) * s - z * s)
}

fn draw_box(
    painter: &egui::Painter,
    rect: Rect,
    u: f32,
    v: f32,
    z: f32,
    r: f32,
    h: f32,
    color: BoxColor,
    surface: Surface,
) {
    let (top_c, left_c, right_c, stroke_c) = palette(color, surface);
    let sw = (rect.width().min(rect.height()) / 40.0).clamp(0.7, 1.25);
    let stroke = Stroke::new(sw, stroke_c);

    // Top face corners (u,v at z+h)
    let t_n = iso(rect, u - r, v - r, z + h);
    let t_e = iso(rect, u + r, v - r, z + h);
    let t_s = iso(rect, u + r, v + r, z + h);
    let t_w = iso(rect, u - r, v + r, z + h);

    // Bottom visible corners (at z)
    let b_e = iso(rect, u + r, v - r, z);
    let b_s = iso(rect, u + r, v + r, z);
    let b_w = iso(rect, u - r, v + r, z);

    // Left face (t_w -> t_s -> b_s -> b_w)
    painter.add(Shape::convex_polygon(
        vec![t_w, t_s, b_s, b_w],
        left_c,
        stroke,
    ));
    // Right face (t_s -> t_e -> b_e -> b_s)
    painter.add(Shape::convex_polygon(
        vec![t_s, t_e, b_e, b_s],
        right_c,
        stroke,
    ));
    // Top face (t_n -> t_e -> t_s -> t_w)
    painter.add(Shape::convex_polygon(
        vec![t_n, t_e, t_s, t_w],
        top_c,
        stroke,
    ));
}

pub fn draw_fourbox(painter: &egui::Painter, rect: Rect, spec: FourBoxSpec, surface: Surface) {
    let r = 10.5;
    let d = 14.5;
    // Canonical back-to-front painter's order: back -> left -> right -> front
    let slots = [
        ((-d, -d), (-1.0, -1.0), spec.back),
        ((-d, d), (-1.0, 1.0), spec.left),
        ((d, -d), (1.0, -1.0), spec.right),
        ((d, d), (1.0, 1.0), spec.front),
    ];
    for ((base_u, base_v), (du, dv), b) in slots {
        let h = 6.0 + b.height.clamp(0.0, 1.0) * 16.0;
        let bump = b.bump.clamp(0.0, 1.0);
        let u = base_u + du * bump * 6.5;
        let v = base_v + dv * bump * 6.5;
        let z = bump * 8.5;
        draw_box(painter, rect, u, v, z, r, h, b.color, surface);
    }
}

/// 3D clockwise orbit spinner with back-to-front painter's sort.
pub fn draw_orbit_spinner(painter: &egui::Painter, rect: Rect, time_sec: f64, surface: Surface) {
    let period = 4.0;
    let t = ((time_sec / period) % 1.0) as f32;
    let seg = (t * 4.0).floor() as usize % 4;
    let local = (t * 4.0).fract();
    let p = (local / 0.74).clamp(0.0, 1.0);
    let smooth = p * p * (3.0 - 2.0 * p);
    let hop = (smooth * std::f32::consts::PI).sin() * 6.5;

    let d = 14.5;
    let corners = [(-d, -d), (d, -d), (d, d), (-d, d)];
    let colors = [
        BoxColor::Lime,
        BoxColor::Paper,
        BoxColor::Forest,
        BoxColor::Paper,
    ];

    let mut boxes: Vec<(f32, f32, f32, BoxColor)> = (0..4)
        .map(|i| {
            let (u0, v0) = corners[(i + seg) % 4];
            let (u1, v1) = corners[(i + seg + 1) % 4];
            let u = u0 + (u1 - u0) * smooth;
            let v = v0 + (v1 - v0) * smooth;
            let z = hop * if i == 0 { 1.3 } else { 0.75 };
            (u, v, z, colors[i])
        })
        .collect();

    boxes.sort_by(|a, b| (a.0 + a.1).partial_cmp(&(b.0 + b.1)).unwrap_or(std::cmp::Ordering::Equal));
    for (u, v, z, color) in boxes {
        draw_box(painter, rect, u, v, z, 10.0, 14.0, color, surface);
    }
}

pub fn widget(ui: &mut egui::Ui, size: f32, spec: FourBoxSpec, surface: Surface) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    draw_fourbox(ui.painter(), rect, spec, surface);
}

pub fn spinner_widget(ui: &mut egui::Ui, size: f32, surface: Surface) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let t = ui.input(|i| i.time);
    draw_orbit_spinner(ui.painter(), rect, t, surface);
    ui.ctx().request_repaint();
}

use crate::crypto_fp::RandomartGrid;
use crate::theme::{blend, with_alpha, Palette};
use egui::{Align2, FontId, Pos2, Rect, Rounding, Sense, Shape, Stroke, Vec2};
use std::f32::consts::{FRAC_PI_2, PI};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtStyle {
    Ascii,
    Cui,
    Ridge,
    Weave,
    Contour,
    Pcb,
}

impl ArtStyle {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ascii => "01 ASCII",
            Self::Cui => "02 CUI",
            Self::Ridge => "03 RIDGE",
            Self::Weave => "04 WEAVE",
            Self::Contour => "05 CONTOUR",
            Self::Pcb => "06 PCB",
        }
    }

    pub fn all() -> &'static [ArtStyle] {
        &[
            Self::Ascii,
            Self::Cui,
            Self::Ridge,
            Self::Weave,
            Self::Contour,
            Self::Pcb,
        ]
    }
}

pub const GLYPH_TABLE: &[&str] = &[
    " ", "·", "∘", "+", "=", "*", "B", "O", "X", "@", "%", "&", "#", "/", "^",
];

#[derive(Debug, Clone, Copy)]
pub struct HoveredCell {
    pub x: usize,
    pub y: usize,
    pub visits: u8,
    pub glyph: &'static str,
}

pub fn decode_digest_bytes(hex_str: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    if let Ok(bytes) = hex::decode(hex_str) {
        let len = bytes.len().min(32);
        out[..len].copy_from_slice(&bytes[..len]);
    }
    out
}

/// Renders the gallery-grade Rectangular Fingerprint Specimen in 4 distinct monochrome artforms:
/// - `01 ASCII`: Framed 17x9 Drunken Bishop glyph specimen
/// - `02 CUI`: Authentic monochrome terminal (32-byte xxd hexdump + raw SSH box + blinking cursor)
/// - `03 RIDGE`: Occluded 9-layer monochrome ridgeline landscape (Unknown Pleasures × seismograph)
/// - `04 WEAVE`: 16x8 bijective 256-bit Bauhaus / Kumiko continuous Truchet ribbon labyrinth
pub fn draw_specimen_plate(
    ui: &mut egui::Ui,
    grid: &RandomartGrid,
    sha256_hex: &str,
    header_label: &str,
    style: ArtStyle,
    show_trail: bool,
    reveal: f32,
    pulse_phase: f32,
    cell_px: f32,
    p: &Palette,
) -> Option<HoveredCell> {
    let digest = decode_digest_bytes(sha256_hex);
    let gap = 2.0_f32;
    let ruler_l = 28.0_f32;
    let ruler_t = 38.0_f32;
    let ruler_b = 32.0_f32;
    let pad_x = 24.0_f32;

    let grid_w = grid.width as f32 * (cell_px + gap) - gap;
    let grid_h = grid.height as f32 * (cell_px + gap) - gap;
    let total_w = grid_w + ruler_l + pad_x * 2.0;
    let total_h = grid_h + ruler_t + ruler_b + 16.0;

    let (rect, resp) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());
    let painter = ui.painter_at(rect);

    // Matte architectural specimen plate + corner crop marks
    draw_plate_frame(&painter, rect, p);

    let hover_pos = resp.hover_pos();

    match style {
        ArtStyle::Ascii => draw_mode_ascii(
            &painter,
            rect,
            grid,
            header_label,
            show_trail,
            reveal,
            pulse_phase,
            cell_px,
            gap,
            ruler_l,
            ruler_t,
            pad_x,
            hover_pos,
            p,
        ),
        ArtStyle::Cui => draw_mode_cui(
            &painter,
            rect,
            grid,
            &digest,
            sha256_hex,
            header_label,
            reveal,
            pulse_phase,
            p,
        ),
        ArtStyle::Ridge => draw_mode_ridge(
            &painter,
            rect,
            grid,
            &digest,
            header_label,
            reveal,
            pulse_phase,
            hover_pos,
            p,
        ),
        ArtStyle::Weave => draw_mode_weave(
            &painter,
            rect,
            grid,
            &digest,
            header_label,
            show_trail,
            reveal,
            hover_pos,
            p,
        ),
        ArtStyle::Contour => draw_mode_contour(
            &painter,
            rect,
            grid,
            &digest,
            header_label,
            reveal,
            hover_pos,
            p,
        ),
        ArtStyle::Pcb => draw_mode_pcb(
            &painter,
            rect,
            grid,
            &digest,
            header_label,
            show_trail,
            reveal,
            pulse_phase,
            hover_pos,
            p,
        ),
    }
}

fn draw_plate_frame(painter: &egui::Painter, rect: Rect, p: &Palette) {
    painter.rect(
        rect,
        Rounding::same(3.0),
        p.well,
        Stroke::new(1.0_f32, p.hairline),
    );

    // Photographic print crop marks at all 4 corners
    let arm = 9.0_f32;
    let m = 7.0_f32;
    let cs = Stroke::new(1.0_f32, p.rule_strong);
    painter.line_segment([Pos2::new(rect.min.x + m, rect.min.y + m), Pos2::new(rect.min.x + m + arm, rect.min.y + m)], cs);
    painter.line_segment([Pos2::new(rect.min.x + m, rect.min.y + m), Pos2::new(rect.min.x + m, rect.min.y + m + arm)], cs);
    painter.line_segment([Pos2::new(rect.max.x - m, rect.min.y + m), Pos2::new(rect.max.x - m - arm, rect.min.y + m)], cs);
    painter.line_segment([Pos2::new(rect.max.x - m, rect.min.y + m), Pos2::new(rect.max.x - m, rect.min.y + m + arm)], cs);
    painter.line_segment([Pos2::new(rect.min.x + m, rect.max.y - m), Pos2::new(rect.min.x + m + arm, rect.max.y - m)], cs);
    painter.line_segment([Pos2::new(rect.min.x + m, rect.max.y - m), Pos2::new(rect.min.x + m, rect.max.y - m - arm)], cs);
    painter.line_segment([Pos2::new(rect.max.x - m, rect.max.y - m), Pos2::new(rect.max.x - m - arm, rect.max.y - m)], cs);
    painter.line_segment([Pos2::new(rect.max.x - m, rect.max.y - m), Pos2::new(rect.max.x - m, rect.max.y - m - arm)], cs);
}

fn draw_cutout_labels(
    painter: &egui::Painter,
    inner_box: Rect,
    top_label: &str,
    bot_label: &str,
    p: &Palette,
) {
    let top_text = format!(" [ {} ] ", top_label.to_uppercase());
    let top_center = Pos2::new(inner_box.center().x, inner_box.min.y);
    let top_galley = painter.layout_no_wrap(top_text.clone(), FontId::monospace(10.0), p.ink);
    painter.rect_filled(
        Rect::from_center_size(top_center, Vec2::new(top_galley.size().x + 6.0, 14.0)),
        Rounding::ZERO,
        p.well,
    );
    painter.text(top_center, Align2::CENTER_CENTER, top_text, FontId::monospace(10.0), p.ink);

    let bot_text = format!(" [ {} ] ", bot_label.to_uppercase());
    let bot_center = Pos2::new(inner_box.center().x, inner_box.max.y);
    let bot_galley = painter.layout_no_wrap(bot_text.clone(), FontId::monospace(9.5), p.ink_mid);
    painter.rect_filled(
        Rect::from_center_size(bot_center, Vec2::new(bot_galley.size().x + 6.0, 14.0)),
        Rounding::ZERO,
        p.well,
    );
    painter.text(bot_center, Align2::CENTER_CENTER, bot_text, FontId::monospace(9.5), p.ink_mid);
}

// ---------------------------------------------------------------------------
// 01 ASCII — Refined Gallery TUI Drunken Bishop Specimen
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn draw_mode_ascii(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    header_label: &str,
    show_trail: bool,
    reveal: f32,
    pulse_phase: f32,
    cell_px: f32,
    gap: f32,
    ruler_l: f32,
    ruler_t: f32,
    pad_x: f32,
    hover_pos: Option<Pos2>,
    p: &Palette,
) -> Option<HoveredCell> {
    let cols = grid.width;
    let rows = grid.height;
    let reveal_c = reveal.clamp(0.0, 1.0);
    let total_steps = grid.walk_path.len().max(1);
    let visible_steps = if reveal_c >= 0.999 {
        total_steps
    } else {
        ((total_steps as f32 * reveal_c).ceil() as usize).clamp(1, total_steps)
    };

    let active_cells: Vec<Vec<u8>> = if visible_steps >= total_steps {
        grid.cells.clone()
    } else {
        let mut f = vec![vec![0u8; cols]; rows];
        for &(wx, wy) in grid.walk_path.iter().skip(1).take(visible_steps.saturating_sub(1)) {
            if wy < rows && wx < cols {
                f[wy][wx] = f[wy][wx].saturating_add(1).min(14);
            }
        }
        f
    };

    let current_tip = grid
        .walk_path
        .get(visible_steps.saturating_sub(1))
        .copied()
        .unwrap_or(grid.end);

    let grid_w = cols as f32 * (cell_px + gap) - gap;
    let grid_h = rows as f32 * (cell_px + gap) - gap;
    let grid_origin = Pos2::new(rect.min.x + pad_x + ruler_l, rect.min.y + ruler_t + 8.0);
    let inner_box = Rect::from_min_size(
        Pos2::new(grid_origin.x - 10.0, grid_origin.y - 10.0),
        Vec2::new(grid_w + 20.0, grid_h + 20.0),
    );

    painter.rect_stroke(inner_box, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
    draw_cutout_labels(painter, inner_box, header_label, "SHA256", p);

    for x in (0..cols).step_by(2) {
        let cx = grid_origin.x + x as f32 * (cell_px + gap) + cell_px * 0.5;
        painter.text(
            Pos2::new(cx, inner_box.min.y - 13.0),
            Align2::CENTER_CENTER,
            format!("{:02}", x),
            FontId::monospace(8.5),
            p.ink_dim,
        );
    }
    for y in 0..rows {
        let cy = grid_origin.y + y as f32 * (cell_px + gap) + cell_px * 0.5;
        painter.text(
            Pos2::new(inner_box.min.x - 10.0, cy),
            Align2::RIGHT_CENTER,
            format!("{:02}", y),
            FontId::monospace(8.5),
            p.ink_dim,
        );
    }

    let cell_center = |cx: usize, cy: usize| -> Pos2 {
        Pos2::new(
            grid_origin.x + cx as f32 * (cell_px + gap) + cell_px * 0.5,
            grid_origin.y + cy as f32 * (cell_px + gap) + cell_px * 0.5,
        )
    };

    let mut hovered = None;
    for y in 0..rows {
        for x in 0..cols {
            let count = active_cells[y][x];
            let min_pos = Pos2::new(
                grid_origin.x + x as f32 * (cell_px + gap),
                grid_origin.y + y as f32 * (cell_px + gap),
            );
            let cell_rect = Rect::from_min_size(min_pos, Vec2::splat(cell_px));
            let is_start = (x, y) == grid.start;
            let is_end = (x, y) == current_tip;
            let norm = (count as f32 / 7.0).clamp(0.0, 1.0);

            if hover_pos.map(|hp| cell_rect.contains(hp)).unwrap_or(false) {
                hovered = Some(HoveredCell {
                    x,
                    y,
                    visits: count,
                    glyph: if is_start {
                        "S"
                    } else if is_end {
                        "E"
                    } else {
                        GLYPH_TABLE[(count as usize).min(GLYPH_TABLE.len() - 1)]
                    },
                });
            }

            if is_start {
                painter.rect_filled(cell_rect.shrink(1.0), Rounding::same(1.5), p.invert_bg);
                painter.text(
                    cell_rect.center(),
                    Align2::CENTER_CENTER,
                    "S",
                    FontId::monospace(cell_px * 0.56),
                    p.invert_fg,
                );
            } else if is_end {
                let pulse = 0.5 + 0.5 * (pulse_phase * 2.4).sin();
                painter.rect_stroke(
                    cell_rect.shrink(0.5),
                    Rounding::same(1.5),
                    Stroke::new(1.5_f32, with_alpha(p.ink, (170.0 + pulse * 85.0) as u8)),
                );
                painter.rect_filled(
                    cell_rect.shrink(3.0),
                    Rounding::same(1.0),
                    with_alpha(p.invert_bg, 26),
                );
                painter.text(
                    cell_rect.center(),
                    Align2::CENTER_CENTER,
                    "E",
                    FontId::monospace(cell_px * 0.56),
                    p.ink,
                );
            } else if count == 0 {
                painter.rect_filled(
                    Rect::from_center_size(cell_rect.center(), Vec2::splat(1.4)),
                    Rounding::ZERO,
                    with_alpha(p.rule_strong, 95),
                );
            } else {
                if count >= 3 {
                    let a = ((norm - 0.25).max(0.0) * 34.0) as u8;
                    painter.rect_filled(
                        cell_rect.shrink(1.0),
                        Rounding::same(1.5),
                        with_alpha(p.invert_bg, a),
                    );
                }
                let glyph = GLYPH_TABLE[(count as usize).min(GLYPH_TABLE.len() - 1)];
                let fg = blend(p.ink_dim, p.ink, 0.30 + norm * 0.70);
                painter.text(
                    cell_rect.center(),
                    Align2::CENTER_CENTER,
                    glyph,
                    FontId::monospace(cell_px * 0.58),
                    fg,
                );
            }

            if hovered.map(|h| h.x == x && h.y == y).unwrap_or(false) {
                painter.rect_stroke(cell_rect.expand(0.5), Rounding::ZERO, Stroke::new(1.0_f32, p.ink));
            }
        }
    }

    if show_trail && visible_steps >= 2 {
        let slice = &grid.walk_path[..visible_steps];
        let n = (slice.len() - 1) as f32;
        for i in 0..(slice.len() - 1) {
            let a = cell_center(slice[i].0, slice[i].1);
            let b = cell_center(slice[i + 1].0, slice[i + 1].1);
            let alpha = (22.0 + (i as f32 / n) * 48.0) as u8;
            painter.line_segment([a, b], Stroke::new(1.0_f32, with_alpha(p.ink, alpha)));
        }
    }

    hovered
}

// ---------------------------------------------------------------------------
// 02 CUI — Live Monochrome Terminal (xxd Hexdump + Raw OpenSSH Box + Cursor)
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn draw_mode_cui(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    digest: &[u8; 32],
    sha256_hex: &str,
    header_label: &str,
    reveal: f32,
    pulse_phase: f32,
    p: &Palette,
) -> Option<HoveredCell> {
    let inner = rect.shrink2(Vec2::new(24.0, 22.0));
    painter.rect_stroke(inner, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
    draw_cutout_labels(painter, inner, header_label, "CUI", p);

    let body_left = inner.min.x + 18.0;
    let body_right = inner.max.x - 18.0;
    let body_w = body_right - body_left;
    let body_top = inner.min.y + 18.0;
    let body_h = (inner.max.y - body_top - 32.0).max(120.0);

    // Command prompt line
    painter.text(
        Pos2::new(body_left, body_top),
        Align2::LEFT_TOP,
        "$ fpscope inspect --sha256 --xxd --art",
        FontId::monospace(10.5),
        p.ink_mid,
    );

    let content_y = body_top + 24.0;
    let content_h = (body_h - 26.0).max(100.0);
    let line_h = (content_h / 11.4).clamp(12.5, 20.0);
    let font_sz = (line_h * 0.68).clamp(9.0, 12.5);
    let reveal_lines = ((reveal.clamp(0.0, 1.0) * 14.0).ceil() as usize).max(1);

    // Subtle vertical divider between xxd hexdump and OpenSSH ASCII box
    let mid_x = body_left + body_w * 0.49;
    painter.line_segment(
        [
            Pos2::new(mid_x - 8.0, content_y + 2.0),
            Pos2::new(mid_x - 8.0, content_y + line_h * 10.6),
        ],
        Stroke::new(1.0_f32, p.hairline),
    );

    // Left column: 32-byte xxd Hexdump
    painter.text(
        Pos2::new(body_left, content_y),
        Align2::LEFT_TOP,
        "OFFSET  0001 0203  ASCII",
        FontId::monospace((font_sz - 1.0).max(8.5)),
        p.ink_dim,
    );

    for row in 0..8 {
        if row + 1 > reveal_lines {
            break;
        }
        let y = content_y + (row as f32 + 1.35) * line_h;
        let off = row * 4;
        let b = &digest[off..off + 4];
        let offset_txt = format!("{:04x}:", off);
        let hex_txt = format!("{:02x}{:02x} {:02x}{:02x}", b[0], b[1], b[2], b[3]);
        let ascii_txt: String = b
            .iter()
            .map(|&ch| if (0x21..=0x7e).contains(&ch) { ch as char } else { '.' })
            .collect();

        painter.text(Pos2::new(body_left, y), Align2::LEFT_TOP, offset_txt, FontId::monospace(font_sz), p.ink_dim);
        painter.text(
            Pos2::new(body_left + font_sz * 4.2, y),
            Align2::LEFT_TOP,
            hex_txt,
            FontId::monospace(font_sz),
            p.ink,
        );
        painter.text(
            Pos2::new(body_left + font_sz * 10.8, y),
            Align2::LEFT_TOP,
            format!("|{}|", ascii_txt),
            FontId::monospace(font_sz),
            p.ink_mid,
        );
    }

    if reveal_lines >= 10 {
        let ones: u32 = digest.iter().map(|b| b.count_ones()).sum();
        painter.text(
            Pos2::new(body_left, content_y + 9.8 * line_h),
            Align2::LEFT_TOP,
            format!("BITS 1:{:03} 0:{:03}  (32B)", ones, 256 - ones),
            FontId::monospace((font_sz - 1.0).max(8.5)),
            p.ink_dim,
        );
    }

    // Right column: Pure authentic OpenSSH ASCII box lines
    let art_x = mid_x + 8.0;
    for (idx, line) in grid.ascii.lines().enumerate() {
        if idx + 1 > reveal_lines {
            break;
        }
        let y = content_y + idx as f32 * line_h;
        let is_frame_line = idx == 0 || idx == 10;
        let col = if is_frame_line { p.ink_mid } else { p.ink };
        painter.text(
            Pos2::new(art_x, y),
            Align2::LEFT_TOP,
            line,
            FontId::monospace(font_sz),
            col,
        );
    }

    // Bottom live prompt + blinking block cursor █ (clean, no horizontal divider line)
    let bot_y = inner.max.y - 18.0;
    let prefix = &sha256_hex[..sha256_hex.len().min(16)];
    let cursor_on = ((pulse_phase * 1.6) as i32) % 2 == 0;
    let prompt = format!(
        "ok  sha256:{}...  [17x9]  {}",
        prefix,
        if cursor_on { "█" } else { " " }
    );
    painter.text(
        Pos2::new(body_left, bot_y),
        Align2::LEFT_CENTER,
        prompt,
        FontId::monospace(10.0),
        p.ink,
    );

    None
}

// ---------------------------------------------------------------------------
// 03 RIDGE — Occluded 9-Layer Monochrome Ridgeline Landscape (Unknown Pleasures)
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn draw_mode_ridge(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    digest: &[u8; 32],
    header_label: &str,
    reveal: f32,
    pulse_phase: f32,
    hover_pos: Option<Pos2>,
    p: &Palette,
) -> Option<HoveredCell> {
    let inner = rect.shrink2(Vec2::new(30.0, 28.0));
    painter.rect_stroke(inner, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
    draw_cutout_labels(painter, inner, header_label, "RIDGE", p);

    // Subtle vertical coordinate hairlines
    let pad_l = 18.0_f32;
    let pad_r = 18.0_f32;
    let plot_l = inner.min.x + pad_l;
    let plot_r = inner.max.x - pad_r;
    let plot_w = (plot_r - plot_l).max(80.0);

    for i in (0..=16).step_by(4) {
        let x = plot_l + plot_w * (i as f32 / 16.0);
        painter.line_segment(
            [Pos2::new(x, inner.min.y + 12.0), Pos2::new(x, inner.max.y - 12.0)],
            Stroke::new(0.8_f32, with_alpha(p.hairline, 130)),
        );
    }

    // Eased rise animation + tiny organic breath
    let ease = 1.0 - (1.0 - reveal.clamp(0.0, 1.0)).powi(3);
    let breath = 1.0 + 0.015 * (pulse_phase * 1.4).sin();

    let rows = grid.height; // 9 ridges
    let top_baseline = inner.min.y + inner.height() * 0.25;
    let bot_baseline = inner.max.y - inner.height() * 0.11;
    let row_step = (bot_baseline - top_baseline) / (rows.saturating_sub(1).max(1) as f32);
    let max_peak = (row_step * 2.55).min(inner.height() * 0.27);

    let samples = 112usize;
    let mut highest_pt = Pos2::new(plot_l, bot_baseline);
    let mut highest_val = 0.0_f32;

    for r in 0..rows {
        let base_y = top_baseline + r as f32 * row_step;

        // Build 17 elevation anchors for this row
        let mut anchors = [0.0_f32; 17];
        for c in 0..17 {
            let visit = (grid.cells[r][c] as f32 / 6.0).clamp(0.0, 1.0);
            let byte_val = digest[(r * 3 + c * 5 + r) % 32] as f32 / 255.0;
            let raw = (visit * 0.65 + byte_val * 0.55).clamp(0.0, 1.15);
            // Smooth edge taper (classic pulsar chart window)
            let t = c as f32 / 16.0;
            let window = (t * PI).sin().powf(0.85);
            anchors[c] = raw * window;
        }

        let mut ridge_pts = Vec::with_capacity(samples + 1);
        for s in 0..=samples {
            let u = s as f32 / samples as f32;
            let fx = u * 16.0;
            let idx = (fx.floor() as usize).min(15);
            let frac = fx - idx as f32;
            // Smooth cosine interpolation between anchors
            let mu = (1.0 - (frac * PI).cos()) * 0.5;
            let val = anchors[idx] * (1.0 - mu) + anchors[idx + 1] * mu;
            let h = val * max_peak * ease * breath;
            let pt = Pos2::new(plot_l + u * plot_w, base_y - h);
            if val > highest_val {
                highest_val = val;
                highest_pt = pt;
            }
            ridge_pts.push(pt);
        }

        // True Painter's Algorithm Occlusion: fill below ridge with matte p.well!
        // Build vertical quad strips from ridge down to baseline+row_step*0.6 (guaranteed convex quads)
        let mask_bottom = (base_y + row_step * 0.75).min(inner.max.y - 2.0);
        for i in 0..samples {
            let p0 = ridge_pts[i];
            let p1 = ridge_pts[i + 1];
            let quad = vec![
                p0,
                p1,
                Pos2::new(p1.x, mask_bottom),
                Pos2::new(p0.x, mask_bottom),
            ];
            painter.add(Shape::convex_polygon(quad, p.well, Stroke::NONE));
        }

        // Row depth shading (back ridges subtle silver, front ridges crisp pure ink)
        let depth = r as f32 / (rows - 1) as f32;
        let line_col = blend(p.ink_mid, p.ink, 0.25 + depth * 0.75);
        let stroke_w = 1.05 + depth * 0.55;
        painter.add(Shape::line(ridge_pts, Stroke::new(stroke_w, line_col)));

        // Subtle row index tick on the left margin
        painter.text(
            Pos2::new(inner.min.x + 8.0, base_y),
            Align2::CENTER_CENTER,
            format!("{:01}", r),
            FontId::monospace(8.0),
            p.ink_dim,
        );
    }

    // Mark global highest peak with precision crosshair
    if ease > 0.6 {
        let cs = Stroke::new(1.0_f32, p.ink);
        painter.circle_filled(highest_pt, 2.5, p.ink);
        painter.line_segment(
            [Pos2::new(highest_pt.x - 6.0, highest_pt.y), Pos2::new(highest_pt.x + 6.0, highest_pt.y)],
            cs,
        );
        painter.text(
            Pos2::new(highest_pt.x + 9.0, highest_pt.y - 8.0),
            Align2::LEFT_CENTER,
            format!("PK {:02}", (highest_val * 99.0).round() as u32),
            FontId::monospace(8.5),
            p.ink_mid,
        );
    }

    // Hover scanner hairline + live telemetry
    if let Some(hp) = hover_pos {
        if inner.contains(hp) && hp.x >= plot_l && hp.x <= plot_r {
            painter.line_segment(
                [Pos2::new(hp.x, inner.min.y + 10.0), Pos2::new(hp.x, inner.max.y - 10.0)],
                Stroke::new(1.0_f32, with_alpha(p.ink, 110)),
            );
            let col_idx = (((hp.x - plot_l) / plot_w) * 16.0).round().clamp(0.0, 16.0) as usize;
            let row_idx = (((hp.y - top_baseline) / row_step).round().clamp(0.0, 8.0)) as usize;
            let v = grid.cells[row_idx][col_idx];
            return Some(HoveredCell {
                x: col_idx,
                y: row_idx,
                visits: v,
                glyph: "▲",
            });
        }
    }

    None
}

// ---------------------------------------------------------------------------
// 04 WEAVE — Bijective 16x8 (256-bit) Bauhaus / Kumiko Truchet Ribbon Labyrinth
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
fn draw_mode_weave(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    digest: &[u8; 32],
    header_label: &str,
    show_trail: bool,
    reveal: f32,
    hover_pos: Option<Pos2>,
    p: &Palette,
) -> Option<HoveredCell> {
    let cols = 16usize;
    let rows = 8usize;

    let inner_avail = rect.shrink2(Vec2::new(34.0, 32.0));
    let tile_sz = (inner_avail.width() / cols as f32)
        .min(inner_avail.height() / rows as f32)
        .floor()
        .max(16.0);
    let weave_w = tile_sz * cols as f32;
    let weave_h = tile_sz * rows as f32;
    let origin = Pos2::new(
        rect.center().x - weave_w * 0.5,
        rect.center().y - weave_h * 0.5 + 2.0,
    );
    let inner_box = Rect::from_min_size(
        Pos2::new(origin.x - 10.0, origin.y - 10.0),
        Vec2::new(weave_w + 20.0, weave_h + 20.0),
    );

    painter.rect_stroke(inner_box, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
    draw_cutout_labels(painter, inner_box, header_label, "WEAVE", p);

    // Axis ticks (00..15 / 00..07)
    for x in (0..cols).step_by(2) {
        let cx = origin.x + (x as f32 + 0.5) * tile_sz;
        painter.text(
            Pos2::new(cx, inner_box.min.y - 12.0),
            Align2::CENTER_CENTER,
            format!("{:02}", x),
            FontId::monospace(8.0),
            p.ink_dim,
        );
    }
    for y in 0..rows {
        let cy = origin.y + (y as f32 + 0.5) * tile_sz;
        painter.text(
            Pos2::new(inner_box.min.x - 9.0, cy),
            Align2::RIGHT_CENTER,
            format!("{:02}", y),
            FontId::monospace(8.0),
            p.ink_dim,
        );
    }

    let max_diag = (cols + rows - 2) as f32;
    let sweep = reveal.clamp(0.0, 1.0) * (max_diag + 2.5);
    let mut hovered = None;

    for y in 0..rows {
        for x in 0..cols {
            let diag = (x + y) as f32;
            if diag > sweep {
                continue;
            }
            let cell_idx = y * cols + x; // 0..127 -> exact 2-bit slice of 256-bit digest
            let byte = digest[cell_idx / 4];
            let shift = (cell_idx % 4) * 2;
            let bits = (byte >> shift) & 0b11;

            // Pull Bishop visit density for subtle double-ribbon weight contrast
            let density = grid.cells[y.min(grid.height - 1)][x.min(grid.width - 1)];
            let bold_tile = density >= 2;

            let tl = Pos2::new(origin.x + x as f32 * tile_sz, origin.y + y as f32 * tile_sz);
            let tile_rect = Rect::from_min_size(tl, Vec2::splat(tile_sz));

            // Whisper-thin construction grid if TRAIL is toggled
            if show_trail {
                painter.rect_stroke(
                    tile_rect,
                    Rounding::ZERO,
                    Stroke::new(0.6_f32, with_alpha(p.hairline, 110)),
                );
            }

            let primary_col = if bold_tile { p.ink } else { blend(p.ink_mid, p.ink, 0.55) };
            let rail_col = if bold_tile { p.ink_mid } else { p.ink_dim };
            let primary_w = if bold_tile { 2.0_f32 } else { 1.35_f32 };
            let rail_offset = (tile_sz * 0.13).clamp(2.2, 4.0);

            let top_m = Pos2::new(tile_rect.center().x, tile_rect.min.y);
            let bot_m = Pos2::new(tile_rect.center().x, tile_rect.max.y);
            let left_m = Pos2::new(tile_rect.min.x, tile_rect.center().y);
            let right_m = Pos2::new(tile_rect.max.x, tile_rect.center().y);

            match bits {
                0 => {
                    // Quarter arcs: Top↔Right (center = TR) and Bottom↔Left (center = BL)
                    let r_mid = tile_sz * 0.5;
                    draw_double_arc(
                        painter,
                        tile_rect.right_top(),
                        r_mid,
                        rail_offset,
                        FRAC_PI_2,
                        PI,
                        primary_w,
                        primary_col,
                        rail_col,
                    );
                    draw_double_arc(
                        painter,
                        tile_rect.left_bottom(),
                        r_mid,
                        rail_offset,
                        -FRAC_PI_2,
                        0.0,
                        primary_w,
                        primary_col,
                        rail_col,
                    );
                }
                1 => {
                    // Quarter arcs: Top↔Left (center = TL) and Bottom↔Right (center = BR)
                    let r_mid = tile_sz * 0.5;
                    draw_double_arc(
                        painter,
                        tile_rect.left_top(),
                        r_mid,
                        rail_offset,
                        0.0,
                        FRAC_PI_2,
                        primary_w,
                        primary_col,
                        rail_col,
                    );
                    draw_double_arc(
                        painter,
                        tile_rect.right_bottom(),
                        r_mid,
                        rail_offset,
                        PI,
                        PI + FRAC_PI_2,
                        primary_w,
                        primary_col,
                        rail_col,
                    );
                }
                2 => {
                    // Over-under Kumiko weave: Horizontal OVER Vertical
                    draw_double_segment_v(painter, top_m, bot_m, rail_offset, primary_w, primary_col, rail_col);
                    // Matte mask cutout at intersection for true over-under depth
                    painter.rect_filled(
                        Rect::from_center_size(tile_rect.center(), Vec2::splat(rail_offset * 2.4 + 3.0)),
                        Rounding::ZERO,
                        p.well,
                    );
                    draw_double_segment_h(painter, left_m, right_m, rail_offset, primary_w, primary_col, rail_col);
                }
                _ => {
                    // Over-under Kumiko weave: Vertical OVER Horizontal
                    draw_double_segment_h(painter, left_m, right_m, rail_offset, primary_w, primary_col, rail_col);
                    painter.rect_filled(
                        Rect::from_center_size(tile_rect.center(), Vec2::splat(rail_offset * 2.4 + 3.0)),
                        Rounding::ZERO,
                        p.well,
                    );
                    draw_double_segment_v(painter, top_m, bot_m, rail_offset, primary_w, primary_col, rail_col);
                }
            }

            // Tiny Bauhaus node accent on high-density cells
            if density >= 4 {
                painter.circle_filled(tile_rect.center(), 2.2, p.ink);
            }

            if hover_pos.map(|hp| tile_rect.contains(hp)).unwrap_or(false) {
                painter.rect_stroke(tile_rect, Rounding::ZERO, Stroke::new(1.0_f32, p.ink));
                hovered = Some(HoveredCell {
                    x,
                    y,
                    visits: density,
                    glyph: match bits {
                        0 => "╭╯",
                        1 => "╰╮",
                        2 => "═╪",
                        _ => "║╬",
                    },
                });
            }
        }
    }

    // Crisp start/end geometric pins mapped into 16x8 space
    let sx = grid.start.0.min(cols - 1);
    let sy = grid.start.1.min(rows - 1);
    let ex = grid.end.0.min(cols - 1);
    let ey = grid.end.1.min(rows - 1);
    let sc = Pos2::new(origin.x + (sx as f32 + 0.5) * tile_sz, origin.y + (sy as f32 + 0.5) * tile_sz);
    let ec = Pos2::new(origin.x + (ex as f32 + 0.5) * tile_sz, origin.y + (ey as f32 + 0.5) * tile_sz);
    painter.circle_filled(sc, 4.5, p.invert_bg);
    painter.circle_filled(ec, 5.0, p.well);
    painter.circle_stroke(ec, 5.0, Stroke::new(1.6_f32, p.ink));

    hovered
}

#[allow(clippy::too_many_arguments)]
fn draw_double_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    offset: f32,
    start_a: f32,
    end_a: f32,
    primary_w: f32,
    primary_col: egui::Color32,
    rail_col: egui::Color32,
) {
    let steps = 14usize;
    let build_arc = |r: f32| -> Vec<Pos2> {
        (0..=steps)
            .map(|i| {
                let a = start_a + (end_a - start_a) * (i as f32 / steps as f32);
                Pos2::new(center.x + r * a.cos(), center.y + r * a.sin())
            })
            .collect()
    };
    painter.add(Shape::line(build_arc(radius), Stroke::new(primary_w, primary_col)));
    if radius > offset + 2.0 {
        painter.add(Shape::line(
            build_arc(radius - offset),
            Stroke::new(0.85_f32, rail_col),
        ));
        painter.add(Shape::line(
            build_arc(radius + offset),
            Stroke::new(0.85_f32, rail_col),
        ));
    }
}

fn draw_double_segment_h(
    painter: &egui::Painter,
    a: Pos2,
    b: Pos2,
    offset: f32,
    primary_w: f32,
    primary_col: egui::Color32,
    rail_col: egui::Color32,
) {
    painter.line_segment([a, b], Stroke::new(primary_w, primary_col));
    painter.line_segment(
        [Pos2::new(a.x, a.y - offset), Pos2::new(b.x, b.y - offset)],
        Stroke::new(0.85_f32, rail_col),
    );
    painter.line_segment(
        [Pos2::new(a.x, a.y + offset), Pos2::new(b.x, b.y + offset)],
        Stroke::new(0.85_f32, rail_col),
    );
}

fn draw_double_segment_v(
    painter: &egui::Painter,
    a: Pos2,
    b: Pos2,
    offset: f32,
    primary_w: f32,
    primary_col: egui::Color32,
    rail_col: egui::Color32,
) {
    painter.line_segment([a, b], Stroke::new(primary_w, primary_col));
    painter.line_segment(
        [Pos2::new(a.x - offset, a.y), Pos2::new(b.x - offset, b.y)],
        Stroke::new(0.85_f32, rail_col),
    );
    painter.line_segment(
        [Pos2::new(a.x + offset, a.y), Pos2::new(b.x + offset, b.y)],
        Stroke::new(0.85_f32, rail_col),
    );
}

// ---------------------------------------------------------------------------
// 05 CONTOUR — Swiss Topographic Marching Squares Isoline Map (等高線)
// ---------------------------------------------------------------------------
fn build_contour_field(grid: &RandomartGrid, digest: &[u8; 32], fw: usize, fh: usize) -> Vec<Vec<f32>> {
    // Collect Gaussian terrain hills from high-visit Bishop cells + deterministic SHA-256 peaks
    let mut peaks: Vec<(f32, f32, f32, f32)> = Vec::new(); // (nx, ny, height, sigma)
    for y in 0..grid.height {
        for x in 0..grid.width {
            let v = grid.cells[y][x];
            if v > 0 {
                let nx = (x as f32 + 0.5) / grid.width as f32;
                let ny = (y as f32 + 0.5) / grid.height as f32;
                let h = 0.25 + (v as f32 / 6.0).min(1.0) * 0.65;
                let sigma = 0.085 + (digest[(x * 7 + y * 3) % 32] as f32 / 255.0) * 0.045;
                peaks.push((nx, ny, h, sigma));
            }
        }
    }
    // Add 6 broad SHA-256 macro-peaks so every hash creates distinct topographic ranges
    for i in 0..6 {
        let nx = 0.14 + (digest[i * 5] as f32 / 255.0) * 0.72;
        let ny = 0.16 + (digest[i * 5 + 1] as f32 / 255.0) * 0.68;
        let h = 0.45 + (digest[i * 5 + 2] as f32 / 255.0) * 0.45;
        let sigma = 0.11 + (digest[i * 5 + 3] as f32 / 255.0) * 0.06;
        peaks.push((nx, ny, h, sigma));
    }

    let mut field = vec![vec![0.0_f32; fw]; fh];
    let mut max_v = 0.001_f32;
    for gy in 0..fh {
        let ny = gy as f32 / (fh - 1) as f32;
        let wy = (ny * PI).sin().powf(0.45);
        for gx in 0..fw {
            let nx = gx as f32 / (fw - 1) as f32;
            let wx = (nx * PI).sin().powf(0.45);
            let mut sum = 0.0_f32;
            for &(px, py, ph, sig) in &peaks {
                let dx = (nx - px) * 1.45; // compensate ~1.8 aspect ratio
                let dy = ny - py;
                let d2 = dx * dx + dy * dy;
                sum += ph * (-d2 / (2.0 * sig * sig)).exp();
            }
            let val = sum * wx * wy;
            field[gy][gx] = val;
            if val > max_v {
                max_v = val;
            }
        }
    }
    for row in &mut field {
        for v in row.iter_mut() {
            *v /= max_v;
        }
    }
    field
}

/// Extracts Marching Squares isoline segments for a given threshold in normalized [0..1] coords.
fn marching_squares_segments(field: &[Vec<f32>], level: f32) -> Vec<((f32, f32), (f32, f32))> {
    let fh = field.len();
    let fw = field[0].len();
    let mut segs = Vec::new();

    let interp = |a: f32, b: f32| -> f32 {
        let d = b - a;
        if d.abs() < 1e-6 {
            0.5
        } else {
            ((level - a) / d).clamp(0.0, 1.0)
        }
    };

    for y in 0..(fh - 1) {
        for x in 0..(fw - 1) {
            let v0 = field[y][x];
            let v1 = field[y][x + 1];
            let v2 = field[y + 1][x + 1];
            let v3 = field[y + 1][x];

            let mut idx = 0u8;
            if v0 >= level { idx |= 8; }
            if v1 >= level { idx |= 4; }
            if v2 >= level { idx |= 2; }
            if v3 >= level { idx |= 1; }
            if idx == 0 || idx == 15 {
                continue;
            }

            let xf = x as f32;
            let yf = y as f32;
            let dw = (fw - 1) as f32;
            let dh = (fh - 1) as f32;

            let top = ((xf + interp(v0, v1)) / dw, yf / dh);
            let right = ((xf + 1.0) / dw, (yf + interp(v1, v2)) / dh);
            let bottom = ((xf + interp(v3, v2)) / dw, (yf + 1.0) / dh);
            let left = (xf / dw, (yf + interp(v0, v3)) / dh);

            match idx {
                1 | 14 => segs.push((left, bottom)),
                2 | 13 => segs.push((bottom, right)),
                3 | 12 => segs.push((left, right)),
                4 | 11 => segs.push((top, right)),
                5 => {
                    segs.push((left, top));
                    segs.push((bottom, right));
                }
                6 | 9 => segs.push((top, bottom)),
                7 | 8 => segs.push((left, top)),
                10 => {
                    segs.push((left, bottom));
                    segs.push((top, right));
                }
                _ => {}
            }
        }
    }
    segs
}

#[allow(clippy::too_many_arguments)]
fn draw_mode_contour(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    digest: &[u8; 32],
    header_label: &str,
    reveal: f32,
    hover_pos: Option<Pos2>,
    p: &Palette,
) -> Option<HoveredCell> {
    let inner = rect.shrink2(Vec2::new(30.0, 28.0));
    painter.rect_stroke(inner, Rounding::ZERO, Stroke::new(1.0_f32, p.rule_strong));
    draw_cutout_labels(painter, inner, header_label, "CONTOUR", p);

    let plot = inner.shrink2(Vec2::new(14.0, 14.0));

    // Faint cartographic coordinate cross-ticks
    for gy in 1..4 {
        let y = plot.min.y + plot.height() * (gy as f32 / 4.0);
        for gx in 1..8 {
            let x = plot.min.x + plot.width() * (gx as f32 / 8.0);
            let s = Stroke::new(0.8_f32, with_alpha(p.hairline, 180));
            painter.line_segment([Pos2::new(x - 3.0, y), Pos2::new(x + 3.0, y)], s);
            painter.line_segment([Pos2::new(x, y - 3.0), Pos2::new(x, y + 3.0)], s);
        }
    }

    let fw = 54usize;
    let fh = 28usize;
    let field = build_contour_field(grid, digest, fw, fh);

    // 8 crisp elevation contour tiers revealed sequentially from valley to summit
    let levels: [f32; 8] = [0.16, 0.27, 0.38, 0.49, 0.60, 0.71, 0.82, 0.91];
    let visible_tiers = ((reveal.clamp(0.0, 1.0) * levels.len() as f32).ceil() as usize).max(1);

    for (ti, &lvl) in levels.iter().take(visible_tiers).enumerate() {
        let is_index = ti % 2 == 1 || ti == levels.len() - 1;
        let col = if is_index {
            blend(p.ink_mid, p.ink, 0.45 + (ti as f32 / levels.len() as f32) * 0.55)
        } else {
            with_alpha(p.ink_mid, 145)
        };
        let stroke = Stroke::new(if is_index { 1.35_f32 } else { 0.85_f32 }, col);
        for ((x0, y0), (x1, y1)) in marching_squares_segments(&field, lvl) {
            let a = Pos2::new(plot.min.x + x0 * plot.width(), plot.min.y + y0 * plot.height());
            let b = Pos2::new(plot.min.x + x1 * plot.width(), plot.min.y + y1 * plot.height());
            painter.line_segment([a, b], stroke);
        }
    }

    // Detect top 2 local summit benchmarks (△ 980m style Swiss survey markers)
    if reveal > 0.55 {
        let mut summits: Vec<(usize, usize, f32)> = Vec::new();
        for y in 2..(fh - 2) {
            for x in 2..(fw - 2) {
                let v = field[y][x];
                if v > 0.72
                    && v >= field[y - 1][x]
                    && v >= field[y + 1][x]
                    && v >= field[y][x - 1]
                    && v >= field[y][x + 1]
                {
                    summits.push((x, y, v));
                }
            }
        }
        summits.sort_by(|a, b| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal));
        for &(sx, sy, sv) in summits.iter().take(3) {
            let pt = Pos2::new(
                plot.min.x + (sx as f32 / (fw - 1) as f32) * plot.width(),
                plot.min.y + (sy as f32 / (fh - 1) as f32) * plot.height(),
            );
            painter.text(pt, Align2::CENTER_CENTER, "△", FontId::monospace(9.5), p.ink);
            painter.text(
                Pos2::new(pt.x + 8.0, pt.y - 6.0),
                Align2::LEFT_CENTER,
                format!("{:03}", (sv * 999.0).round() as u32),
                FontId::monospace(8.0),
                p.ink_mid,
            );
        }
    }

    // Hover live elevation crosshair
    if let Some(hp) = hover_pos {
        if plot.contains(hp) {
            let nx = ((hp.x - plot.min.x) / plot.width()).clamp(0.0, 1.0);
            let ny = ((hp.y - plot.min.y) / plot.height()).clamp(0.0, 1.0);
            let s = Stroke::new(0.8_f32, with_alpha(p.ink, 90));
            painter.line_segment([Pos2::new(hp.x, plot.min.y), Pos2::new(hp.x, plot.max.y)], s);
            painter.line_segment([Pos2::new(plot.min.x, hp.y), Pos2::new(plot.max.x, hp.y)], s);
            let gx = (nx * (fw - 1) as f32).round() as usize;
            let gy = (ny * (fh - 1) as f32).round() as usize;
            let elev = (field[gy][gx] * 99.0).round() as u8;
            return Some(HoveredCell {
                x: (nx * 16.0).round() as usize,
                y: (ny * 8.0).round() as usize,
                visits: elev,
                glyph: "△",
            });
        }
    }

    None
}

// ---------------------------------------------------------------------------
// 06 PCB — Monochrome Octilinear (45°/90°) Printed Circuit Board Layout
// ---------------------------------------------------------------------------
fn octilinear_points(a: Pos2, b: Pos2) -> Vec<Pos2> {
    let dx = b.x - a.x;
    let dy = b.y - a.y;
    let adx = dx.abs();
    let ady = dy.abs();
    if adx < 0.5 || ady < 0.5 || (adx - ady).abs() < 0.5 {
        vec![a, b]
    } else if adx > ady {
        let diag = ady;
        let mid = Pos2::new(a.x + dx.signum() * diag, b.y);
        vec![a, mid, b]
    } else {
        let diag = adx;
        let mid = Pos2::new(b.x, a.y + dy.signum() * diag);
        vec![a, mid, b]
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_mode_pcb(
    painter: &egui::Painter,
    rect: Rect,
    grid: &RandomartGrid,
    digest: &[u8; 32],
    header_label: &str,
    show_trail: bool,
    reveal: f32,
    pulse_phase: f32,
    hover_pos: Option<Pos2>,
    p: &Palette,
) -> Option<HoveredCell> {
    let inner = rect.shrink2(Vec2::new(26.0, 24.0));
    painter.rect_stroke(inner, Rounding::same(2.0), Stroke::new(1.2_f32, p.rule_strong));
    draw_cutout_labels(painter, inner, header_label, "PCB", p);

    // Corner mounting screw holes (classic PCB hardware feel)
    for corner in [
        Pos2::new(inner.min.x + 10.0, inner.min.y + 10.0),
        Pos2::new(inner.max.x - 10.0, inner.min.y + 10.0),
        Pos2::new(inner.min.x + 10.0, inner.max.y - 10.0),
        Pos2::new(inner.max.x - 10.0, inner.max.y - 10.0),
    ] {
        painter.circle_stroke(corner, 4.2, Stroke::new(1.1_f32, p.rule_strong));
        painter.circle_filled(corner, 2.0, p.canvas);
    }

    // Edge bus contact fingers on left & right rails driven by digest bytes
    let pin_count = 8usize;
    let rail_top = inner.min.y + 30.0;
    let rail_bot = inner.max.y - 30.0;
    for i in 0..pin_count {
        let t = i as f32 / (pin_count - 1) as f32;
        let y = rail_top + (rail_bot - rail_top) * t;
        let left_active = (digest[i] & 1) == 1;
        let right_active = (digest[16 + i] & 1) == 1;
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(inner.min.x + 1.0, y - 2.5), Vec2::new(8.0, 5.0)),
            Rounding::ZERO,
            if left_active { p.ink } else { p.hairline },
        );
        painter.rect_filled(
            Rect::from_min_size(Pos2::new(inner.max.x - 9.0, y - 2.5), Vec2::new(8.0, 5.0)),
            Rounding::ZERO,
            if right_active { p.ink } else { p.hairline },
        );
    }

    let board = inner.shrink2(Vec2::new(26.0, 22.0));
    let cell_w = board.width() / (grid.width - 1) as f32;
    let cell_h = board.height() / (grid.height - 1) as f32;
    let node_pos = |gx: usize, gy: usize| -> Pos2 {
        Pos2::new(board.min.x + gx as f32 * cell_w, board.min.y + gy as f32 * cell_h)
    };

    // Optional faint PCB via pitch grid when TRAIL is ON
    if show_trail {
        for gy in 0..grid.height {
            for gx in 0..grid.width {
                painter.circle_filled(node_pos(gx, gy), 0.9, with_alpha(p.hairline, 180));
            }
        }
    }

    // Silkscreen IC package around the highest-visit central hub
    let mut hub = (grid.width / 2, grid.height / 2);
    let mut hub_v = 0u8;
    for gy in 1..(grid.height - 1) {
        for gx in 1..(grid.width - 1) {
            if grid.cells[gy][gx] > hub_v {
                hub_v = grid.cells[gy][gx];
                hub = (gx, gy);
            }
        }
    }
    let hub_center = node_pos(hub.0, hub.1);
    let ic_rect = Rect::from_center_size(hub_center, Vec2::new(cell_w * 2.2, cell_h * 2.2));
    painter.rect(
        ic_rect,
        Rounding::ZERO,
        with_alpha(p.surface, 200),
        Stroke::new(1.0_f32, p.rule_strong),
    );
    // Pin-1 dot on IC package
    painter.circle_filled(Pos2::new(ic_rect.min.x + 5.0, ic_rect.min.y + 5.0), 1.6, p.ink);
    painter.text(
        ic_rect.center(),
        Align2::CENTER_CENTER,
        "U1·SHA",
        FontId::monospace(8.5),
        p.ink_dim,
    );

    // Draw sequential 45°/90° octilinear copper traces along the Drunken Bishop walk
    let total_steps = grid.walk_path.len().max(1);
    let visible_steps = ((total_steps as f32 * reveal.clamp(0.0, 1.0)).ceil() as usize).clamp(1, total_steps);
    let slice = &grid.walk_path[..visible_steps];

    if slice.len() >= 2 {
        let denom = (slice.len() - 1) as f32;
        for i in 0..(slice.len() - 1) {
            let a = node_pos(slice[i].0, slice[i].1);
            let b = node_pos(slice[i + 1].0, slice[i + 1].1);
            let prog = i as f32 / denom;
            let visits = grid.cells[slice[i + 1].1][slice[i + 1].0];
            let trace_w = if visits >= 3 { 2.0_f32 } else { 1.25_f32 };
            let col = blend(p.ink_dim, p.ink, 0.35 + prog * 0.65);
            let pts = octilinear_points(a, b);
            painter.add(Shape::line(pts, Stroke::new(trace_w, col)));
        }
    }

    // Secondary bus spurs connecting edge pins to nearest visited nodes
    for i in 0..pin_count {
        let t = i as f32 / (pin_count - 1) as f32;
        let y = rail_top + (rail_bot - rail_top) * t;
        let gy = ((t * (grid.height - 1) as f32).round() as usize).min(grid.height - 1);
        if (digest[i] & 1) == 1 {
            let p_start = Pos2::new(inner.min.x + 9.0, y);
            let p_end = node_pos(0, gy);
            painter.add(Shape::line(
                octilinear_points(p_start, p_end),
                Stroke::new(1.0_f32, with_alpha(p.ink_mid, 140)),
            ));
        }
        if (digest[16 + i] & 1) == 1 {
            let p_start = Pos2::new(inner.max.x - 9.0, y);
            let p_end = node_pos(grid.width - 1, gy);
            painter.add(Shape::line(
                octilinear_points(p_start, p_end),
                Stroke::new(1.0_f32, with_alpha(p.ink_mid, 140)),
            ));
        }
    }

    // Draw annular PCB vias (copper ring + dark drill hole) on every visited node
    let mut hovered = None;
    for gy in 0..grid.height {
        for gx in 0..grid.width {
            let v = grid.cells[gy][gx];
            let pt = node_pos(gx, gy);
            if v > 0 {
                let r = (2.6 + v as f32 * 0.45).min(5.2);
                painter.circle_filled(pt, r, p.well);
                painter.circle_stroke(
                    pt,
                    r,
                    Stroke::new(if v >= 3 { 1.6_f32 } else { 1.1_f32 }, p.ink),
                );
                painter.circle_filled(pt, (r * 0.38).max(1.0), p.well);
            }
            if let Some(hp) = hover_pos {
                if hp.distance(pt) <= (cell_w.min(cell_h) * 0.45) {
                    painter.circle_stroke(pt, 7.0, Stroke::new(1.0_f32, p.ink));
                    hovered = Some(HoveredCell {
                        x: gx,
                        y: gy,
                        visits: v,
                        glyph: "◎",
                    });
                }
            }
        }
    }

    // Test-point pads for Start (TP-S) & End (TP-E)
    let tip = slice.last().copied().unwrap_or(grid.end);
    let sp = node_pos(grid.start.0, grid.start.1);
    let ep = node_pos(tip.0, tip.1);
    painter.rect_filled(Rect::from_center_size(sp, Vec2::splat(11.0)), Rounding::ZERO, p.invert_bg);
    painter.text(sp, Align2::CENTER_CENTER, "S", FontId::monospace(8.5), p.invert_fg);
    painter.text(Pos2::new(sp.x + 9.0, sp.y - 8.0), Align2::LEFT_CENTER, "TP-S", FontId::monospace(7.5), p.ink_mid);

    let pulse_a = (165.0 + 90.0 * (0.5 + 0.5 * (pulse_phase * 2.5).sin())) as u8;
    painter.circle_filled(ep, 6.2, p.well);
    painter.circle_stroke(ep, 6.2, Stroke::new(1.8_f32, with_alpha(p.ink, pulse_a)));
    painter.text(ep, Align2::CENTER_CENTER, "E", FontId::monospace(8.5), p.ink);
    painter.text(Pos2::new(ep.x + 9.0, ep.y - 8.0), Align2::LEFT_CENTER, "TP-E", FontId::monospace(7.5), p.ink);

    hovered
}

// ---------------------------------------------------------------------------
// Helpers: Safety-Number Hex Blocks & Monochrome Entropy Strip
// ---------------------------------------------------------------------------
pub fn format_safety_blocks(hex_str: &str) -> (String, String) {
    let upper = hex_str.to_uppercase();
    let chunks: Vec<&str> = upper
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    let mid = chunks.len() / 2;
    (chunks[..mid].join("  "), chunks[mid..].join("  "))
}

pub fn draw_entropy_strip(ui: &mut egui::Ui, bits: f32, max_bits: f32, p: &Palette) {
    let ratio = (bits / max_bits).clamp(0.0, 1.0);
    let segments = 24usize;
    let filled = (ratio * segments as f32).round() as usize;

    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().min(220.0), 8.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let gap = 2.5_f32;
    let seg_w = (rect.width() - (segments - 1) as f32 * gap) / segments as f32;

    for i in 0..segments {
        let x = rect.min.x + i as f32 * (seg_w + gap);
        let r = Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(seg_w, rect.height()));
        let col = if i < filled { p.ink } else { p.hairline };
        painter.rect_filled(r, Rounding::ZERO, col);
    }
}

// ---------------------------------------------------------------------------
// Archival Vector SVG Poster Exporter (Supports all 4 Modes!)
// ---------------------------------------------------------------------------
#[allow(clippy::too_many_arguments)]
pub fn generate_specimen_svg(
    grid: &RandomartGrid,
    title: &str,
    header_tag: &str,
    sha256_hex: &str,
    openssh_fp: Option<&str>,
    style: ArtStyle,
    show_trail: bool,
    dark_mode: bool,
    font_family: &str,
) -> String {
    let (bg, well, ink, ink_mid, ink_dim, rule) = if dark_mode {
        ("#060607", "#030304", "#F5F5F7", "#9C9CA6", "#565660", "#2A2A32")
    } else {
        ("#F4F3EE", "#ECEBE5", "#0C0C0E", "#54545A", "#908E88", "#C8C6BE")
    };

    let digest = decode_digest_bytes(sha256_hex);
    let mut body = String::new();

    match style {
        ArtStyle::Ascii => {
            let cell = 44.0_f32;
            let gap = 4.0_f32;
            let ox = 194.0_f32;
            let oy = 178.0_f32;
            let gw = grid.width as f32 * (cell + gap) - gap;
            let gh = grid.height as f32 * (cell + gap) - gap;

            body.push_str(&format!(
                r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="none" stroke="{}" stroke-width="1.5"/>"##,
                ox - 16.0, oy - 16.0, gw + 32.0, gh + 32.0, ink_dim
            ));
            body.push_str(&format!(
                r##"<rect x="{:.1}" y="{:.1}" width="260" height="24" fill="{}"/>
<text x="{:.1}" y="{:.1}" text-anchor="middle" fill="{}" font-family="{}" font-size="14" letter-spacing="2">[ {} ]</text>"##,
                ox + gw * 0.5 - 130.0, oy - 28.0, well,
                ox + gw * 0.5, oy - 11.0, ink, font_family, xml_escape(&header_tag.to_uppercase())
            ));

            for y in 0..grid.height {
                for x in 0..grid.width {
                    let count = grid.cells[y][x];
                    let rx = ox + x as f32 * (cell + gap);
                    let ry = oy + y as f32 * (cell + gap);
                    let cx = rx + cell * 0.5;
                    let cy = ry + cell * 0.5;
                    if (x, y) == grid.start {
                        body.push_str(&format!(
                            r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="{}"/>
<text x="{:.1}" y="{:.1}" text-anchor="middle" fill="{}" font-family="{}" font-size="22" font-weight="700">S</text>"##,
                            rx + 2.0, ry + 2.0, cell - 4.0, cell - 4.0, ink, cx, cy + 8.0, bg, font_family
                        ));
                    } else if (x, y) == grid.end {
                        body.push_str(&format!(
                            r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="{}" stroke="{}" stroke-width="2"/>
<text x="{:.1}" y="{:.1}" text-anchor="middle" fill="{}" font-family="{}" font-size="22" font-weight="700">E</text>"##,
                            rx + 2.0, ry + 2.0, cell - 4.0, cell - 4.0, well, ink, cx, cy + 8.0, ink, font_family
                        ));
                    } else if count == 0 {
                        body.push_str(&format!(
                            r##"<rect x="{:.1}" y="{:.1}" width="2.5" height="2.5" fill="{}"/>"##,
                            cx - 1.25, cy - 1.25, rule
                        ));
                    } else {
                        let g = GLYPH_TABLE[(count as usize).min(GLYPH_TABLE.len() - 1)];
                        let fill = if count >= 3 { ink } else { ink_mid };
                        body.push_str(&format!(
                            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" fill="{}" font-family="{}" font-size="23">{}</text>"##,
                            cx, cy + 8.0, fill, font_family, xml_escape(g)
                        ));
                    }
                }
            }
            if show_trail {
                let pts: Vec<String> = grid
                    .walk_path
                    .iter()
                    .map(|&(x, y)| format!("{:.1},{:.1}", ox + x as f32 * (cell + gap) + cell * 0.5, oy + y as f32 * (cell + gap) + cell * 0.5))
                    .collect();
                body.push_str(&format!(
                    r##"<polyline points="{}" fill="none" stroke="{}" stroke-width="1.2" opacity="0.22"/>"##,
                    pts.join(" "), ink
                ));
            }
        }
        ArtStyle::Cui => {
            body.push_str(&format!(
                r##"<rect x="112" y="148" width="976" height="476" fill="{}" stroke="{}" stroke-width="1.5"/>
<rect x="470" y="136" width="260" height="24" fill="{}"/>
<text x="600" y="153" text-anchor="middle" fill="{}" font-family="{}" font-size="14" letter-spacing="2">[ {} ]</text>
<text x="144" y="206" fill="{}" font-family="{}" font-size="15">$ fpscope inspect --sha256 --xxd --art</text>"##,
                well, ink_dim, well, ink, font_family, xml_escape(&header_tag.to_uppercase()), ink_mid, font_family
            ));
            for row in 0..8 {
                let off = row * 4;
                let b = &digest[off..off + 4];
                let ascii: String = b
                    .iter()
                    .map(|&ch| if (0x21..=0x7e).contains(&ch) { ch as char } else { '.' })
                    .collect();
                let y = 256.0 + row as f32 * 32.0;
                body.push_str(&format!(
                    r##"<text x="144" y="{:.1}" fill="{}" font-family="{}" font-size="16">{:04x}:  {:02x}{:02x} {:02x}{:02x}   |{}|</text>"##,
                    y, ink, font_family, off, b[0], b[1], b[2], b[3], xml_escape(&ascii)
                ));
            }
            for (idx, line) in grid.ascii.lines().enumerate() {
                let y = 250.0 + idx as f32 * 28.0;
                body.push_str(&format!(
                    r##"<text x="640" y="{:.1}" fill="{}" font-family="{}" font-size="17" xml:space="preserve">{}</text>"##,
                    y, ink, font_family, xml_escape(line)
                ));
            }
            body.push_str(&format!(
                r##"<text x="144" y="596" fill="{}" font-family="{}" font-size="14">ok  sha256:{}...  [17x9]  █</text>"##,
                ink, font_family, &sha256_hex[..sha256_hex.len().min(16)]
            ));
        }
        ArtStyle::Ridge => {
            let lx = 136.0_f32;
            let rx = 1064.0_f32;
            let pw = rx - lx;
            let top_b = 248.0_f32;
            let bot_b = 576.0_f32;
            let step = (bot_b - top_b) / 8.0;
            let max_peak = step * 2.55;

            body.push_str(&format!(
                r##"<rect x="112" y="148" width="976" height="476" fill="{}" stroke="{}" stroke-width="1.5"/>"##,
                well, ink_dim
            ));
            for r in 0..9 {
                let base_y = top_b + r as f32 * step;
                let mut anchors = [0.0_f32; 17];
                for c in 0..17 {
                    let visit = (grid.cells[r][c] as f32 / 6.0).clamp(0.0, 1.0);
                    let bv = digest[(r * 3 + c * 5 + r) % 32] as f32 / 255.0;
                    let w = ((c as f32 / 16.0) * PI).sin().powf(0.85);
                    anchors[c] = (visit * 0.65 + bv * 0.55).clamp(0.0, 1.15) * w;
                }
                let mut pts = Vec::new();
                for s in 0..=112 {
                    let u = s as f32 / 112.0;
                    let fx = u * 16.0;
                    let idx = (fx.floor() as usize).min(15);
                    let mu = (1.0 - ((fx - idx as f32) * PI).cos()) * 0.5;
                    let val = anchors[idx] * (1.0 - mu) + anchors[idx + 1] * mu;
                    pts.push(format!("{:.1},{:.1}", lx + u * pw, base_y - val * max_peak));
                }
                let poly = format!(
                    "{:.1},{:.1} {} {:.1},{:.1}",
                    lx,
                    base_y + step * 0.7,
                    pts.join(" "),
                    rx,
                    base_y + step * 0.7
                );
                let col = if r >= 5 { ink } else { ink_mid };
                body.push_str(&format!(
                    r##"<polygon points="{}" fill="{}"/>
<polyline points="{}" fill="none" stroke="{}" stroke-width="1.8"/>"##,
                    poly, well, pts.join(" "), col
                ));
            }
        }
        ArtStyle::Weave => {
            let tile = 54.0_f32;
            let ox = (1200.0 - tile * 16.0) * 0.5;
            let oy = 170.0_f32;
            let off = 7.0_f32;
            body.push_str(&format!(
                r##"<rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="none" stroke="{}" stroke-width="1.5"/>"##,
                ox - 16.0, oy - 16.0, tile * 16.0 + 32.0, tile * 8.0 + 32.0, ink_dim
            ));
            for y in 0..8 {
                for x in 0..16 {
                    let ci = y * 16 + x;
                    let bits = (digest[ci / 4] >> ((ci % 4) * 2)) & 0b11;
                    let density = grid.cells[y][x];
                    let col = if density >= 2 { ink } else { ink_mid };
                    let sw = if density >= 2 { "2.2" } else { "1.5" };
                    let tx = ox + x as f32 * tile;
                    let ty = oy + y as f32 * tile;
                    let half = tile * 0.5;

                    match bits {
                        0 => {
                            for (r, s, c) in [(half, sw, col), (half - off, "0.9", ink_dim), (half + off, "0.9", ink_dim)] {
                                body.push_str(&format!(
                                    r##"<path d="M {:.1} {:.1} A {:.1} {:.1} 0 0 0 {:.1} {:.1}" fill="none" stroke="{}" stroke-width="{}"/>"##,
                                    tx + tile - r, ty, r, r, tx + tile, ty + r, c, s
                                ));
                                body.push_str(&format!(
                                    r##"<path d="M {:.1} {:.1} A {:.1} {:.1} 0 0 1 {:.1} {:.1}" fill="none" stroke="{}" stroke-width="{}"/>"##,
                                    tx, ty + tile - r, r, r, tx + r, ty + tile, c, s
                                ));
                            }
                        }
                        1 => {
                            for (r, s, c) in [(half, sw, col), (half - off, "0.9", ink_dim), (half + off, "0.9", ink_dim)] {
                                body.push_str(&format!(
                                    r##"<path d="M {:.1} {:.1} A {:.1} {:.1} 0 0 1 {:.1} {:.1}" fill="none" stroke="{}" stroke-width="{}"/>"##,
                                    tx + r, ty, r, r, tx, ty + r, c, s
                                ));
                                body.push_str(&format!(
                                    r##"<path d="M {:.1} {:.1} A {:.1} {:.1} 0 0 0 {:.1} {:.1}" fill="none" stroke="{}" stroke-width="{}"/>"##,
                                    tx + tile, ty + tile - r, r, r, tx + tile - r, ty + tile, c, s
                                ));
                            }
                        }
                        2 => {
                            body.push_str(&format!(
                                r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="{}"/>
<rect x="{:.1}" y="{:.1}" width="18" height="18" fill="{}"/>
<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="{}"/>"##,
                                tx + half, ty, tx + half, ty + tile, col, sw,
                                tx + half - 9.0, ty + half - 9.0, well,
                                tx, ty + half, tx + tile, ty + half, col, sw
                            ));
                        }
                        _ => {
                            body.push_str(&format!(
                                r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="{}"/>
<rect x="{:.1}" y="{:.1}" width="18" height="18" fill="{}"/>
<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="{}"/>"##,
                                tx, ty + half, tx + tile, ty + half, col, sw,
                                tx + half - 9.0, ty + half - 9.0, well,
                                tx + half, ty, tx + half, ty + tile, col, sw
                            ));
                        }
                    }
                }
            }
        }
        ArtStyle::Contour => {
            let lx = 136.0_f32;
            let ty = 166.0_f32;
            let pw = 928.0_f32;
            let ph = 442.0_f32;
            body.push_str(&format!(
                r##"<rect x="112" y="148" width="976" height="476" fill="{}" stroke="{}" stroke-width="1.5"/>"##,
                well, ink_dim
            ));
            let field = build_contour_field(grid, &digest, 54, 28);
            let levels: [f32; 8] = [0.16, 0.27, 0.38, 0.49, 0.60, 0.71, 0.82, 0.91];
            for (ti, &lvl) in levels.iter().enumerate() {
                let is_idx = ti % 2 == 1 || ti == levels.len() - 1;
                let col = if is_idx { ink } else { ink_mid };
                let sw = if is_idx { "1.6" } else { "0.9" };
                for ((x0, y0), (x1, y1)) in marching_squares_segments(&field, lvl) {
                    body.push_str(&format!(
                        r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="{}"/>"##,
                        lx + x0 * pw, ty + y0 * ph, lx + x1 * pw, ty + y1 * ph, col, sw
                    ));
                }
            }
        }
        ArtStyle::Pcb => {
            let bx = 164.0_f32;
            let by = 186.0_f32;
            let bw = 872.0_f32;
            let bh = 400.0_f32;
            let cw = bw / (grid.width - 1) as f32;
            let ch = bh / (grid.height - 1) as f32;
            let np = |gx: usize, gy: usize| Pos2::new(bx + gx as f32 * cw, by + gy as f32 * ch);

            body.push_str(&format!(
                r##"<rect x="112" y="148" width="976" height="476" fill="{}" stroke="{}" stroke-width="1.6"/>"##,
                well, ink_dim
            ));
            if grid.walk_path.len() >= 2 {
                for i in 0..(grid.walk_path.len() - 1) {
                    let pts = octilinear_points(
                        np(grid.walk_path[i].0, grid.walk_path[i].1),
                        np(grid.walk_path[i + 1].0, grid.walk_path[i + 1].1),
                    );
                    let pt_str: Vec<String> = pts.iter().map(|pt| format!("{:.1},{:.1}", pt.x, pt.y)).collect();
                    let sw = if grid.cells[grid.walk_path[i + 1].1][grid.walk_path[i + 1].0] >= 3 { "2.4" } else { "1.4" };
                    body.push_str(&format!(
                        r##"<polyline points="{}" fill="none" stroke="{}" stroke-width="{}"/>"##,
                        pt_str.join(" "), ink, sw
                    ));
                }
            }
            for gy in 0..grid.height {
                for gx in 0..grid.width {
                    let v = grid.cells[gy][gx];
                    if v > 0 {
                        let pt = np(gx, gy);
                        let r = (4.0 + v as f32 * 0.7).min(8.0);
                        body.push_str(&format!(
                            r##"<circle cx="{:.1}" cy="{:.1}" r="{:.1}" fill="{}" stroke="{}" stroke-width="1.8"/>"##,
                            pt.x, pt.y, r, well, ink
                        ));
                    }
                }
            }
        }
    }

    let (h1, h2) = format_safety_blocks(sha256_hex);
    let sub_line = openssh_fp.unwrap_or(sha256_hex);

    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="840" viewBox="0 0 1200 840">
  <rect width="1200" height="840" fill="{bg}"/>
  <rect x="44" y="44" width="1112" height="752" fill="{well}" stroke="{rule}" stroke-width="1.2"/>
  <text x="84" y="96" fill="{ink_dim}" font-family="{ff}" font-size="13" letter-spacing="4">FPSCOPE · {mode}</text>
  <text x="1116" y="96" text-anchor="end" fill="{ink}" font-family="{ff}" font-size="14" font-weight="700">{title}</text>
  <line x1="84" y1="116" x2="1116" y2="116" stroke="{rule}" stroke-width="1"/>
  {body}
  <line x1="84" y1="658" x2="1116" y2="658" stroke="{rule}" stroke-width="1"/>
  <text x="84" y="698" fill="{ink}" font-family="{ff}" font-size="20" letter-spacing="2">{h1}</text>
  <text x="84" y="728" fill="{ink_mid}" font-family="{ff}" font-size="20" letter-spacing="2">{h2}</text>
  <text x="84" y="766" fill="{ink_dim}" font-family="{ff}" font-size="12">{sub}</text>
</svg>"##,
        bg = bg,
        well = well,
        rule = rule,
        ink = ink,
        ink_mid = ink_mid,
        ink_dim = ink_dim,
        ff = font_family,
        mode = style.label(),
        title = xml_escape(title),
        body = body,
        h1 = xml_escape(&h1),
        h2 = xml_escape(&h2),
        sub = xml_escape(sub_line),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

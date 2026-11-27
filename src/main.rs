#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod clipboard_watch;
mod crypto_fp;
mod dir_seal;
mod store;
mod system_fp;
mod theme;
mod tls_watch;
mod visuals;

use app::FingerPrintApp;
use eframe::egui;
use std::sync::Arc;

fn generate_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let pattern: [[u8; 5]; 5] = [
        [1, 0, 1, 0, 1],
        [0, 1, 1, 1, 0],
        [1, 1, 0, 1, 1],
        [0, 1, 1, 1, 0],
        [1, 0, 1, 0, 1],
    ];

    for y in 0..size {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            let in_box = x >= 4 && x < 60 && y >= 4 && y < 60;
            if !in_box {
                continue;
            }
            let is_border = x == 4 || x == 59 || y == 4 || y == 59;
            let mut v = 8u8;
            if is_border {
                v = 240;
            } else if x >= 12 && x < 52 && y >= 12 && y < 52 {
                let gx = (x - 12) / 8;
                let gy = (y - 12) / 8;
                let lx = (x - 12) % 8;
                let ly = (y - 12) % 8;
                if gx < 5 && gy < 5 && lx >= 1 && lx <= 6 && ly >= 1 && ly <= 6 {
                    v = if pattern[gy][gx] == 1 { 250 } else { 28 };
                }
            }
            rgba[idx] = v;
            rgba[idx + 1] = v;
            rgba[idx + 2] = v;
            rgba[idx + 3] = 255;
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FPSCOPE")
            .with_decorations(false)
            .with_inner_size([1320.0, 820.0])
            .with_min_inner_size([1020.0, 660.0])
            .with_icon(Arc::new(generate_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "FPSCOPE",
        options,
        Box::new(|cc| {
            let gpu_renderer = cc.gl.as_ref().map(|gl| unsafe {
                use eframe::glow::HasContext;
                gl.get_parameter_string(eframe::glow::RENDERER)
            });
            Ok(Box::new(FingerPrintApp::new(cc, gpu_renderer)))
        }),
    )
}

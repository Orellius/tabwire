use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::{ImageFormat, ImageReader, Rgb, RgbImage};
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

pub const DEFAULT_DIFF_THRESHOLD: u8 = 18;
const MAX_IMAGE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const DIFF_CELL_SIZE: u32 = 8;
const MAX_DIFF_BOXES: usize = 64;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DiffBox {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisualDiffReport {
    pub matched_dimensions: bool,
    pub current_dimensions: [u32; 2],
    pub baseline_dimensions: [u32; 2],
    pub threshold: u8,
    pub diff_pixels: u64,
    pub total_pixels: u64,
    pub changed_pct: f64,
    pub changed_boxes: Vec<DiffBox>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_image_path: Option<String>,
}

pub struct EncodedImage {
    pub base64: String,
    pub mime_type: &'static str,
    pub width: u32,
    pub height: u32,
    pub orig_bytes: usize,
    pub out_bytes: usize,
}

/// Decodes a base64 PNG/JPEG screenshot, optionally downscales to `max_width`,
/// and encodes as crisp JPEG (`quality` 40..=95) to slash vision latency & payload size.
pub fn compress_to_jpeg(
    input_b64: &str,
    max_width: u32,
    quality: u8,
) -> Result<EncodedImage, String> {
    let raw = B64
        .decode(input_b64.trim())
        .map_err(|e| format!("base64 decode failed: {e}"))?;
    let orig_bytes = raw.len();

    let reader = ImageReader::new(Cursor::new(&raw))
        .with_guessed_format()
        .map_err(|e| format!("image format detect failed: {e}"))?;
    let mut img = reader
        .decode()
        .map_err(|e| format!("image decode failed: {e}"))?;

    if max_width > 0 && img.width() > max_width {
        let new_h =
            ((img.height() as f64) * (max_width as f64 / img.width() as f64)).round() as u32;
        img = img.resize_exact(max_width, new_h.max(1), FilterType::Triangle);
    }

    let rgb = img.to_rgb8();
    let (width, height) = (rgb.width(), rgb.height());
    let q = quality.clamp(40, 95);
    let mut out = Vec::with_capacity(orig_bytes / 4);
    let mut enc = JpegEncoder::new_with_quality(&mut out, q);
    enc.encode_image(&rgb)
        .map_err(|e| format!("jpeg encode failed: {e}"))?;

    let out_bytes = out.len();
    Ok(EncodedImage {
        base64: B64.encode(&out),
        mime_type: "image/jpeg",
        width,
        height,
        orig_bytes,
        out_bytes,
    })
}

fn decode_rgb_bytes(bytes: &[u8]) -> Result<RgbImage, String> {
    let reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| format!("image format detect failed: {e}"))?;
    let img = reader
        .decode()
        .map_err(|e| format!("image decode failed: {e}"))?;
    Ok(img.to_rgb8())
}

fn decode_rgb_file(path: &Path) -> Result<RgbImage, String> {
    let file =
        File::open(path).map_err(|e| format!("failed opening image '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_IMAGE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading image '{}': {e}", path.display()))?;
    if buf.len() as u64 > MAX_IMAGE_FILE_BYTES {
        return Err(format!(
            "image '{}' exceeds {} MiB limit",
            path.display(),
            MAX_IMAGE_FILE_BYTES / (1024 * 1024)
        ));
    }
    decode_rgb_bytes(&buf)
}

#[derive(Clone, Copy)]
struct CellBounds {
    active: bool,
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
}

impl Default for CellBounds {
    fn default() -> Self {
        Self {
            active: false,
            min_x: u32::MAX,
            min_y: u32::MAX,
            max_x: 0,
            max_y: 0,
        }
    }
}

impl CellBounds {
    fn include(&mut self, x: u32, y: u32) {
        self.active = true;
        if x < self.min_x {
            self.min_x = x;
        }
        if y < self.min_y {
            self.min_y = y;
        }
        if x > self.max_x {
            self.max_x = x;
        }
        if y > self.max_y {
            self.max_y = y;
        }
    }
}

fn pixel_exceeds_threshold(a: Rgb<u8>, b: Rgb<u8>, threshold: u8) -> bool {
    let dr = a[0].abs_diff(b[0]);
    let dg = a[1].abs_diff(b[1]);
    let db = a[2].abs_diff(b[2]);
    dr.max(dg).max(db) > threshold
}

fn save_annotated_diff(
    current: &RgbImage,
    baseline: &RgbImage,
    threshold: u8,
    boxes: &[DiffBox],
    out_path: &Path,
) -> Result<String, String> {
    let mut annotated = current.clone();
    let (w, h) = (annotated.width(), annotated.height());

    for y in 0..h {
        for x in 0..w {
            let cur = *current.get_pixel(x, y);
            let base = *baseline.get_pixel(x, y);
            if pixel_exceeds_threshold(cur, base, threshold) {
                annotated.put_pixel(
                    x,
                    y,
                    Rgb([(cur[0] / 2).saturating_add(127), cur[1] / 2, cur[2] / 2]),
                );
            }
        }
    }

    let border = Rgb([255, 59, 48]);
    for b in boxes {
        if b.w == 0 || b.h == 0 || w == 0 || h == 0 {
            continue;
        }
        let x0 = b.x.min(w - 1);
        let y0 = b.y.min(h - 1);
        let x1 = b.x.saturating_add(b.w - 1).min(w - 1);
        let y1 = b.y.saturating_add(b.h - 1).min(h - 1);
        for thickness in 0..2u32 {
            let yt = y0.saturating_add(thickness).min(y1);
            let yb = y1.saturating_sub(thickness).max(y0);
            for x in x0..=x1 {
                annotated.put_pixel(x, yt, border);
                annotated.put_pixel(x, yb, border);
            }
            let xl = x0.saturating_add(thickness).min(x1);
            let xr = x1.saturating_sub(thickness).max(x0);
            for y in y0..=y1 {
                annotated.put_pixel(xl, y, border);
                annotated.put_pixel(xr, y, border);
            }
        }
    }

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed creating diff output directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }

    let is_png = out_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("png"));

    if is_png {
        annotated
            .save_with_format(out_path, ImageFormat::Png)
            .map_err(|e| format!("failed saving diff PNG '{}': {e}", out_path.display()))?;
    } else {
        let mut out_bytes = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut out_bytes, 85);
        enc.encode_image(&annotated)
            .map_err(|e| format!("failed encoding diff JPEG: {e}"))?;
        std::fs::write(out_path, out_bytes)
            .map_err(|e| format!("failed writing diff JPEG '{}': {e}", out_path.display()))?;
    }

    Ok(out_path.display().to_string())
}

/// Visually diffs `current` against `baseline` using a per-channel RGB threshold,
/// clusters differing pixels into tight bounding boxes, and optionally saves an annotated image.
pub fn diff_rgb_images(
    current: &RgbImage,
    baseline: &RgbImage,
    threshold: u8,
    diff_out: Option<&Path>,
) -> Result<VisualDiffReport, String> {
    let (cw, ch) = current.dimensions();
    let (bw, bh) = baseline.dimensions();

    if cw != bw || ch != bh {
        let total_pixels = u64::from(cw.max(bw)) * u64::from(ch.max(bh));
        return Ok(VisualDiffReport {
            matched_dimensions: false,
            current_dimensions: [cw, ch],
            baseline_dimensions: [bw, bh],
            threshold,
            diff_pixels: total_pixels,
            total_pixels,
            changed_pct: if total_pixels > 0 { 100.0 } else { 0.0 },
            changed_boxes: Vec::new(),
            diff_image_path: None,
        });
    }

    let total_pixels = u64::from(cw) * u64::from(ch);
    if total_pixels == 0 {
        return Ok(VisualDiffReport {
            matched_dimensions: true,
            current_dimensions: [cw, ch],
            baseline_dimensions: [bw, bh],
            threshold,
            diff_pixels: 0,
            total_pixels: 0,
            changed_pct: 0.0,
            changed_boxes: Vec::new(),
            diff_image_path: None,
        });
    }

    let grid_w = cw.div_ceil(DIFF_CELL_SIZE) as usize;
    let grid_h = ch.div_ceil(DIFF_CELL_SIZE) as usize;
    let mut cells = vec![CellBounds::default(); grid_w * grid_h];
    let mut diff_pixels = 0u64;

    for y in 0..ch {
        let gy = (y / DIFF_CELL_SIZE) as usize;
        let row_off = gy * grid_w;
        for x in 0..cw {
            let cur = *current.get_pixel(x, y);
            let base = *baseline.get_pixel(x, y);
            if pixel_exceeds_threshold(cur, base, threshold) {
                diff_pixels += 1;
                let gx = (x / DIFF_CELL_SIZE) as usize;
                cells[row_off + gx].include(x, y);
            }
        }
    }

    let mut visited = vec![false; grid_w * grid_h];
    let mut queue = VecDeque::new();
    let mut changed_boxes = Vec::new();

    for gy in 0..grid_h {
        for gx in 0..grid_w {
            let start = gy * grid_w + gx;
            if !cells[start].active || visited[start] {
                continue;
            }
            visited[start] = true;
            queue.push_back((gx, gy));

            let mut min_x = u32::MAX;
            let mut min_y = u32::MAX;
            let mut max_x = 0u32;
            let mut max_y = 0u32;

            while let Some((cx, cy)) = queue.pop_front() {
                let c = cells[cy * grid_w + cx];
                min_x = min_x.min(c.min_x);
                min_y = min_y.min(c.min_y);
                max_x = max_x.max(c.max_x);
                max_y = max_y.max(c.max_y);

                let y_lo = cy.saturating_sub(1);
                let y_hi = (cy + 1).min(grid_h - 1);
                let x_lo = cx.saturating_sub(1);
                let x_hi = (cx + 1).min(grid_w - 1);
                for ny in y_lo..=y_hi {
                    for nx in x_lo..=x_hi {
                        let nidx = ny * grid_w + nx;
                        if cells[nidx].active && !visited[nidx] {
                            visited[nidx] = true;
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }

            changed_boxes.push(DiffBox {
                x: min_x,
                y: min_y,
                w: max_x - min_x + 1,
                h: max_y - min_y + 1,
            });
        }
    }

    // Prioritize largest changed regions and cap output for low-token MCP responses.
    changed_boxes.sort_by(|a, b| {
        let area_a = u64::from(a.w) * u64::from(a.h);
        let area_b = u64::from(b.w) * u64::from(b.h);
        area_b
            .cmp(&area_a)
            .then_with(|| a.y.cmp(&b.y))
            .then_with(|| a.x.cmp(&b.x))
    });
    changed_boxes.truncate(MAX_DIFF_BOXES);

    let changed_pct =
        ((diff_pixels as f64) * 100.0 / (total_pixels as f64) * 100.0).round() / 100.0;

    let diff_image_path = match diff_out {
        Some(path) => Some(save_annotated_diff(
            current,
            baseline,
            threshold,
            &changed_boxes,
            path,
        )?),
        None => None,
    };

    Ok(VisualDiffReport {
        matched_dimensions: true,
        current_dimensions: [cw, ch],
        baseline_dimensions: [bw, bh],
        threshold,
        diff_pixels,
        total_pixels,
        changed_pct,
        changed_boxes,
        diff_image_path,
    })
}

/// Diffs encoded PNG/JPEG screenshot bytes against a baseline image file on disk.
pub fn diff_image_bytes_against_file(
    current_bytes: &[u8],
    baseline_path: &Path,
    threshold: u8,
    diff_out: Option<&Path>,
) -> Result<VisualDiffReport, String> {
    let current = decode_rgb_bytes(current_bytes)?;
    let baseline = decode_rgb_file(baseline_path)?;
    diff_rgb_images(&current, &baseline, threshold, diff_out)
}

/// Diffs two image files on disk (`current_path` vs `baseline_path`).
pub fn diff_image_files(
    current_path: &Path,
    baseline_path: &Path,
    threshold: u8,
    diff_out: Option<&Path>,
) -> Result<VisualDiffReport, String> {
    let current = decode_rgb_file(current_path)?;
    let baseline = decode_rgb_file(baseline_path)?;
    diff_rgb_images(&current, &baseline, threshold, diff_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compresses_png_and_downscales() {
        let mut img = RgbImage::new(2000, 1000);
        for (x, y, p) in img.enumerate_pixels_mut() {
            let h = x
                .wrapping_mul(374761393)
                .wrapping_add(y.wrapping_mul(668265263))
                ^ (x.wrapping_mul(y));
            *p = Rgb([
                (h & 0xff) as u8,
                ((h >> 8) & 0xff) as u8,
                ((h >> 16) & 0xff) as u8,
            ]);
        }
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();
        let b64 = B64.encode(&png_bytes);

        let res = compress_to_jpeg(&b64, 1280, 72).unwrap();
        let raw_jpg = B64.decode(&res.base64).unwrap();
        assert_eq!(res.mime_type, "image/jpeg");
        assert_eq!(&raw_jpg[..2], &[0xFF, 0xD8]);
        assert_eq!(res.width, 1280);
        assert_eq!(res.height, 640);
        assert!(res.out_bytes < res.orig_bytes);
    }

    fn solid_image(w: u32, h: u32, color: [u8; 3]) -> RgbImage {
        RgbImage::from_pixel(w, h, Rgb(color))
    }

    #[test]
    fn visual_diff_identical_images_report_zero_changes() {
        let base = solid_image(120, 80, [30, 40, 50]);
        let cur = base.clone();
        let rep = diff_rgb_images(&cur, &base, DEFAULT_DIFF_THRESHOLD, None).unwrap();
        assert!(rep.matched_dimensions);
        assert_eq!(rep.diff_pixels, 0);
        assert_eq!(rep.total_pixels, 120 * 80);
        assert_eq!(rep.changed_pct, 0.0);
        assert!(rep.changed_boxes.is_empty());
        assert!(rep.diff_image_path.is_none());
    }

    #[test]
    fn visual_diff_detects_known_rectangles_and_saves_annotated_image() {
        let base = solid_image(200, 120, [20, 20, 20]);
        let mut cur = base.clone();

        // Region 1: (20, 30, 40, 25) -> 1000 px
        for y in 30..55 {
            for x in 20..60 {
                cur.put_pixel(x, y, Rgb([220, 220, 220]));
            }
        }
        // Region 2: (140, 80, 20, 15) -> 300 px
        for y in 80..95 {
            for x in 140..160 {
                cur.put_pixel(x, y, Rgb([50, 200, 90]));
            }
        }

        let dir = std::env::temp_dir().join(format!("tabwire-vdiff-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out_png = dir.join("diff.png");

        let rep = diff_rgb_images(&cur, &base, DEFAULT_DIFF_THRESHOLD, Some(&out_png)).unwrap();
        assert!(rep.matched_dimensions);
        assert_eq!(rep.diff_pixels, 1300);
        assert_eq!(rep.total_pixels, 24_000);
        assert_eq!(rep.changed_pct, 5.42);
        assert_eq!(
            rep.changed_boxes,
            vec![
                DiffBox {
                    x: 20,
                    y: 30,
                    w: 40,
                    h: 25
                },
                DiffBox {
                    x: 140,
                    y: 80,
                    w: 20,
                    h: 15
                }
            ]
        );
        assert_eq!(
            rep.diff_image_path.as_deref(),
            Some(out_png.to_string_lossy().as_ref())
        );
        let saved = decode_rgb_file(&out_png).unwrap();
        assert_eq!(saved.dimensions(), (200, 120));

        // Verify file-to-file helper too
        let base_png = dir.join("base.png");
        let cur_png = dir.join("cur.png");
        base.save_with_format(&base_png, ImageFormat::Png).unwrap();
        cur.save_with_format(&cur_png, ImageFormat::Png).unwrap();
        let file_rep = diff_image_files(&cur_png, &base_png, DEFAULT_DIFF_THRESHOLD, None).unwrap();
        assert_eq!(file_rep.diff_pixels, 1300);
        assert_eq!(file_rep.changed_boxes, rep.changed_boxes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn visual_diff_ignores_sub_threshold_noise() {
        let base = solid_image(100, 100, [100, 100, 100]);
        let mut cur = base.clone();
        for y in 0..100 {
            for x in 0..100 {
                let delta = ((x + y) % 10) as u8; // max delta = 9 <= 18
                cur.put_pixel(x, y, Rgb([100 + delta, 100 - delta, 100 + (delta / 2)]));
            }
        }
        let rep = diff_rgb_images(&cur, &base, DEFAULT_DIFF_THRESHOLD, None).unwrap();
        assert!(rep.matched_dimensions);
        assert_eq!(rep.diff_pixels, 0);
        assert_eq!(rep.changed_pct, 0.0);
        assert!(rep.changed_boxes.is_empty());
    }

    #[test]
    fn visual_diff_handles_dimension_mismatch_without_panicking() {
        let base = solid_image(1280, 720, [10, 10, 10]);
        let cur = solid_image(800, 600, [10, 10, 10]);
        let rep = diff_rgb_images(&cur, &base, DEFAULT_DIFF_THRESHOLD, None).unwrap();
        assert!(!rep.matched_dimensions);
        assert_eq!(rep.current_dimensions, [800, 600]);
        assert_eq!(rep.baseline_dimensions, [1280, 720]);
        assert_eq!(rep.total_pixels, 1280 * 720);
        assert_eq!(rep.diff_pixels, 1280 * 720);
        assert_eq!(rep.changed_pct, 100.0);
        assert!(rep.changed_boxes.is_empty());
        assert!(rep.diff_image_path.is_none());
    }
}

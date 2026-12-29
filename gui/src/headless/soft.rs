//! A tiny software rasteriser for egui meshes (so UI can be reviewed without a window).
use egui::epaint::{ImageData, Primitive, Vertex};
use egui::{ClippedPrimitive, Color32, TextureId, TexturesDelta};
use std::collections::HashMap;

struct Tex {
    w: usize,
    h: usize,
    px: Vec<Color32>,
}

pub struct Raster {
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
    tex: HashMap<TextureId, Tex>,
}

impl Raster {
    pub fn new(w: usize, h: usize, bg: Color32) -> Raster {
        let mut rgba = Vec::with_capacity(w * h * 4);
        for _ in 0..w * h {
            rgba.extend_from_slice(&[bg.r(), bg.g(), bg.b(), 255]);
        }
        Raster { w, h, rgba, tex: HashMap::new() }
    }

    /// Number of pixels that differ from the top-left pixel colour... counted over the whole frame (a rough 'how busy').
    pub fn ink(&self) -> usize {
        let mut n = 0;
        let mut prev = [0u8; 3];
        for p in self.rgba.chunks_exact(4) {
            if p[..3] != prev {
                n += 1;
            }
            prev.copy_from_slice(&p[..3]);
        }
        n
    }

    pub fn clear(&mut self, bg: Color32) {
        for p in self.rgba.chunks_exact_mut(4) {
            p.copy_from_slice(&[bg.r(), bg.g(), bg.b(), 255]);
        }
    }

    pub fn apply_textures(&mut self, d: &TexturesDelta) {
        for (id, delta) in &d.set {
            let (iw, ih, pixels): (usize, usize, Vec<Color32>) = match &delta.image {
                ImageData::Color(img) => (img.size[0], img.size[1], img.pixels.clone()),
                ImageData::Font(f) => (f.size[0], f.size[1], f.srgba_pixels(None).collect()),
            };
            match delta.pos {
                None => {
                    self.tex.insert(*id, Tex { w: iw, h: ih, px: pixels });
                }
                Some([x0, y0]) => {
                    if let Some(t) = self.tex.get_mut(id) {
                        for y in 0..ih {
                            for x in 0..iw {
                                if let Some(d) = t.px.get_mut((y0 + y) * t.w + x0 + x) {
                                    *d = pixels[y * iw + x];
                                }
                            }
                        }
                    }
                }
            }
        }
        for id in &d.free {
            self.tex.remove(id);
        }
    }

    pub fn paint(&mut self, prims: &[ClippedPrimitive], ppp: f32) {
        let texmap = std::mem::take(&mut self.tex);
        for cp in prims {
            let Primitive::Mesh(m) = &cp.primitive else { continue };
            let clip = cp.clip_rect;
            let (cx0, cy0) = (((clip.min.x * ppp).floor().max(0.0)) as i32, ((clip.min.y * ppp).floor().max(0.0)) as i32);
            let (cx1, cy1) = (((clip.max.x * ppp).ceil().min(self.w as f32)) as i32, ((clip.max.y * ppp).ceil().min(self.h as f32)) as i32);
            let Some(tex) = texmap.get(&m.texture_id) else { continue };
            for t in m.indices.chunks_exact(3) {
                let v = [m.vertices[t[0] as usize], m.vertices[t[1] as usize], m.vertices[t[2] as usize]];
                self.tri(&v, tex, ppp, (cx0, cy0, cx1, cy1));
            }
        }
        self.tex = texmap;
    }

    fn tri(&mut self, v: &[Vertex; 3], tex: &Tex, ppp: f32, clip: (i32, i32, i32, i32)) {
        let p: Vec<(f32, f32)> = v.iter().map(|x| (x.pos.x * ppp, x.pos.y * ppp)).collect();
        let minx = p.iter().map(|a| a.0).fold(f32::MAX, f32::min).floor().max(clip.0 as f32) as i32;
        let maxx = p.iter().map(|a| a.0).fold(f32::MIN, f32::max).ceil().min(clip.2 as f32) as i32;
        let miny = p.iter().map(|a| a.1).fold(f32::MAX, f32::min).floor().max(clip.1 as f32) as i32;
        let maxy = p.iter().map(|a| a.1).fold(f32::MIN, f32::max).ceil().min(clip.3 as f32) as i32;
        let area = (p[1].0 - p[0].0) * (p[2].1 - p[0].1) - (p[2].0 - p[0].0) * (p[1].1 - p[0].1);
        if area.abs() < 1e-6 {
            return;
        }
        for y in miny..maxy {
            for x in minx..maxx {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let w0 = ((p[1].0 - px) * (p[2].1 - py) - (p[2].0 - px) * (p[1].1 - py)) / area;
                let w1 = ((p[2].0 - px) * (p[0].1 - py) - (p[0].0 - px) * (p[2].1 - py)) / area;
                let w2 = 1.0 - w0 - w1;
                if w0 < -0.001 || w1 < -0.001 || w2 < -0.001 {
                    continue;
                }
                let u = w0 * v[0].uv.x + w1 * v[1].uv.x + w2 * v[2].uv.x;
                let vv = w0 * v[0].uv.y + w1 * v[1].uv.y + w2 * v[2].uv.y;
                let tx = ((u * tex.w as f32) as usize).min(tex.w - 1);
                let ty = ((vv * tex.h as f32) as usize).min(tex.h - 1);
                let t = tex.px[ty * tex.w + tx];
                let c = [0, 1, 2].map(|i| v[i].color);
                let ch = |f: fn(Color32) -> u8| (w0 * f(c[0]) as f32 + w1 * f(c[1]) as f32 + w2 * f(c[2]) as f32) / 255.0;
                let (cr, cg, cb, ca) = (ch(|c| c.r()), ch(|c| c.g()), ch(|c| c.b()), ch(|c| c.a()));
                let sr = t.r() as f32 * cr;
                let sg = t.g() as f32 * cg;
                let sb = t.b() as f32 * cb;
                let sa = t.a() as f32 / 255.0 * ca;
                let i = (y as usize * self.w + x as usize) * 4;
                let d = &mut self.rgba[i..i + 4];
                d[0] = (sr + d[0] as f32 * (1.0 - sa)).min(255.0) as u8;
                d[1] = (sg + d[1] as f32 * (1.0 - sa)).min(255.0) as u8;
                d[2] = (sb + d[2] as f32 * (1.0 - sa)).min(255.0) as u8;
            }
        }
    }

    pub fn save_png(&self, path: &std::path::Path) -> std::io::Result<()> {
        let f = std::fs::File::create(path)?;
        let mut enc = png::Encoder::new(std::io::BufWriter::new(f), self.w as u32, self.h as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().map_err(std::io::Error::other)?;
        w.write_image_data(&self.rgba).map_err(std::io::Error::other)
    }
}

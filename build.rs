use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=qati.manifest");
    println!("cargo:rerun-if-changed=assets/wintun.dll");
    println!("cargo:rerun-if-changed=src/brand.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let has_gui = env::var("CARGO_FEATURE_GUI").is_ok();

        if has_gui && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            let manifest_path = manifest_dir.join("qati.manifest");
            if manifest_path.exists() {
                println!("cargo:rustc-link-arg-bin=qati=/MANIFEST:EMBED");
                println!("cargo:rustc-link-arg-bin=qati=/MANIFESTUAC:NO");
                println!(
                    "cargo:rustc-link-arg-bin=qati=/MANIFESTINPUT:{}",
                    manifest_path.display()
                );
            }
        }

        if let Ok(out_dir) = env::var("OUT_DIR") {
            let out_path = PathBuf::from(&out_dir);

            if has_gui && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
                // Generate multi-resolution Q icon (.ico) and compile Win32 resource (.res) for qati.exe.
                let ico_bytes = build_multi_res_ico(&[16, 32, 48, 64]);
                let ico_out = out_path.join("qati.ico");
                if let Err(e) = fs::write(&ico_out, &ico_bytes) {
                    println!("cargo:warning=Failed to write {}: {e}", ico_out.display());
                } else {
                    let rc_path = out_path.join("qati.rc");
                    let res_path = out_path.join("qati.res");
                    if let Err(e) = fs::write(&rc_path, "1 ICON \"qati.ico\"\r\n") {
                        println!("cargo:warning=Failed to write {}: {e}", rc_path.display());
                    } else if let Some(rc_exe) = find_rc_exe() {
                        match Command::new(&rc_exe)
                            .arg("/nologo")
                            .arg("/fo")
                            .arg(&res_path)
                            .arg(&rc_path)
                            .current_dir(&out_path)
                            .status()
                        {
                            Ok(st) if st.success() && res_path.exists() => {
                                println!("cargo:rustc-link-arg-bin=qati={}", res_path.display());
                            }
                            Ok(st) => {
                                println!("cargo:warning=rc.exe exited with status {st} compiling icon resource");
                            }
                            Err(e) => {
                                println!("cargo:warning=Failed to run rc.exe ({}): {e}", rc_exe.display());
                            }
                        }
                    } else {
                        println!("cargo:warning=Windows SDK rc.exe not found; skipping executable icon embed");
                    }
                }
            }

            // Copy assets/wintun.dll into target/<profile>/wintun.dll
            let src_dll = manifest_dir.join("assets").join("wintun.dll");
            if src_dll.exists() {
                if let Some(profile_dir) = out_path.ancestors().nth(3) {
                    let dst_dll = profile_dir.join("wintun.dll");
                    if let Err(e) = fs::copy(&src_dll, &dst_dll) {
                        println!(
                            "cargo:warning=Failed to copy {} to {}: {e}",
                            src_dll.display(),
                            dst_dll.display()
                        );
                    }
                }
            }
        }
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where.exe").arg("rc.exe").output() {
        if output.status.success() {
            if let Some(first) = String::from_utf8_lossy(&output.stdout).lines().next() {
                let p = PathBuf::from(first.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if kits_bin.is_dir() {
        let mut versions: Vec<PathBuf> = fs::read_dir(kits_bin)
            .ok()?
            .filter_map(|e| e.ok())
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(best) = versions.pop() {
            return Some(best);
        }
    }
    None
}

fn build_multi_res_ico(sizes: &[u32]) -> Vec<u8> {
    let count = sizes.len() as u16;
    let mut dir = Vec::with_capacity(6 + sizes.len() * 16);
    dir.extend_from_slice(&0u16.to_le_bytes()); // reserved
    dir.extend_from_slice(&1u16.to_le_bytes()); // type = 1 (ICO)
    dir.extend_from_slice(&count.to_le_bytes());

    let mut images: Vec<Vec<u8>> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push(encode_ico_dib_entry(sz));
    }

    let mut offset = (6 + sizes.len() * 16) as u32;
    for (idx, &sz) in sizes.iter().enumerate() {
        let w_byte = if sz >= 256 { 0u8 } else { sz as u8 };
        let img_len = images[idx].len() as u32;
        dir.push(w_byte);
        dir.push(w_byte);
        dir.push(0); // palette
        dir.push(0); // reserved
        dir.extend_from_slice(&1u16.to_le_bytes()); // planes
        dir.extend_from_slice(&32u16.to_le_bytes()); // bpp
        dir.extend_from_slice(&img_len.to_le_bytes());
        dir.extend_from_slice(&offset.to_le_bytes());
        offset += img_len;
    }

    for img in images {
        dir.extend_from_slice(&img);
    }
    dir
}

fn encode_ico_dib_entry(size: u32) -> Vec<u8> {
    let rgba = render_q_logo_rgba(size);
    let s = size as usize;
    let xor_bytes = s * s * 4;
    let and_stride = s.div_ceil(32) * 4;
    let and_bytes = and_stride * s;

    let mut out = Vec::with_capacity(40 + xor_bytes + and_bytes);
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // height * 2 for XOR + AND mask
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bitcount
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&((xor_bytes + and_bytes) as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA pixel rows
    for y in (0..s).rev() {
        for x in 0..s {
            let idx = (y * s + x) * 4;
            out.push(rgba[idx + 2]);
            out.push(rgba[idx + 1]);
            out.push(rgba[idx]);
            out.push(rgba[idx + 3]);
        }
    }

    // AND mask (0 = visible, 1 = transparent when alpha == 0)
    for y in (0..s).rev() {
        let mut row = vec![0u8; and_stride];
        for x in 0..s {
            let alpha = rgba[(y * s + x) * 4 + 3];
            if alpha == 0 {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        out.extend_from_slice(&row);
    }

    out
}

fn render_q_logo_rgba(size: u32) -> Vec<u8> {
    let s = size as usize;
    let mut rgba = vec![0u8; s * s * 4];
    let sf = s as f32;
    let cx = (sf - 1.0) * 0.5;
    let cy = (sf - 1.0) * 0.5;
    let half = sf * 0.5;
    let corner_r = sf * 0.22;
    let ring_r = sf * 0.26;
    let ring_half_w = (sf * 0.085).max(1.25);

    for y in 0..s {
        for x in 0..s {
            let idx = (y * s + x) * 4;
            let px = x as f32 - cx;
            let py = y as f32 - cy;

            let qx = px.abs() - (half - corner_r - 0.5);
            let qy = py.abs() - (half - corner_r - 0.5);
            let outside = (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - corner_r;
            let badge_alpha = (0.5 - outside).clamp(0.0, 1.0);
            if badge_alpha <= 0.0 {
                continue;
            }

            let rim = ((outside + 1.6).max(0.0) / 1.6).clamp(0.0, 1.0);
            let mut r = 9.0 + rim * 52.0;
            let mut g = 9.0 + rim * 20.0;
            let mut b = 13.0 + rim * 85.0;

            let grad = ((1.0 - ((px + py) / sf + 0.5)).clamp(0.0, 1.0)) * 0.35;
            r += grad * 28.0;
            g += grad * 10.0;
            b += grad * 48.0;

            let dist_center = px.hypot(py);
            let ring_sdf = (dist_center - ring_r).abs() - ring_half_w;

            let ax = sf * 0.06;
            let ay = sf * 0.06;
            let bx = sf * 0.29;
            let by = sf * 0.29;
            let abx = bx - ax;
            let aby = by - ay;
            let t = (((px - ax) * abx + (py - ay) * aby) / (abx * abx + aby * aby)).clamp(0.0, 1.0);
            let tail_dist = ((px - (ax + t * abx)).hypot(py - (ay + t * aby))) - (ring_half_w * 0.92);

            let q_sdf = ring_sdf.min(tail_dist);
            let q_alpha = (0.6 - q_sdf).clamp(0.0, 1.0);
            if q_alpha > 0.0 {
                let shade = (1.0 - (py / sf + 0.35)).clamp(0.0, 1.0);
                let qr = 168.0 + shade * 24.0;
                let qg = 85.0 + shade * 47.0;
                let qb = 247.0 + shade * 5.0;
                r = r * (1.0 - q_alpha) + qr * q_alpha;
                g = g * (1.0 - q_alpha) + qg * q_alpha;
                b = b * (1.0 - q_alpha) + qb * q_alpha;
            }

            rgba[idx] = r.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (badge_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    rgba
}

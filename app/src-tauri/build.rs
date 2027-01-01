fn unsupported<T>(color:&str)->T { panic!("unsupported design color {color}") }

/// The tray menu is drawn natively. Its colours, radii and sizes come from the
/// interface's own design file, so the two cannot drift apart.
fn design_tokens() {
 const SOURCE: &str="../src/design/tokens.css";
 println!("cargo:rerun-if-changed={SOURCE}");
 println!("cargo:rerun-if-changed=build.rs");
 let raw=std::fs::read_to_string(SOURCE).expect("read design tokens");
 let mut css=String::new();let mut rest=raw.as_str();
 while let Some((head,tail))=rest.split_once("/*"){css.push_str(head);rest=tail.split_once("*/").expect("unclosed comment").1;}
 css.push_str(rest);
 let block=|head:&str|->String{let start=css.find(head).unwrap_or_else(||panic!("missing {head}"))+head.len();css[start..].split('}').next().unwrap().to_owned()};
 let get=|block:&str,name:&str|->String{let key=format!("--{name}:");block.split(';').find_map(|d|d.trim().strip_prefix(&key).map(|v|v.trim().to_owned())).unwrap_or_else(||panic!("missing design token --{name}"))};
 let color=|text:&str|->[u8;4]{
  if let Some(hex)=text.strip_prefix('#'){if hex.len()!=6{unsupported::<()>(text)}let c=|i:usize|u8::from_str_radix(&hex[i..i+2],16).unwrap_or_else(|_|unsupported(text));return [c(0),c(2),c(4),255];}
  let inner=text.strip_prefix("rgba(").or_else(||text.strip_prefix("rgb(")).and_then(|v|v.strip_suffix(')')).unwrap_or_else(||unsupported(text));
  let parts:Vec<&str>=inner.split(|c:char|c==','||c=='/'||c.is_whitespace()).filter(|p|!p.is_empty()).collect();
  let c=|i:usize|parts.get(i).and_then(|p|p.parse::<u8>().ok()).unwrap_or_else(||unsupported(text));
  let a=parts.get(3).map_or(1.0,|p|p.strip_suffix('%').map_or_else(||p.parse::<f32>().unwrap_or_else(|_|unsupported(text)),|p|p.parse::<f32>().unwrap_or_else(|_|unsupported(text))/100.0));
  [c(0),c(1),c(2),(a*255.0).round() as u8]
 };
 let colors=[("card","canvas"),("selected","thumb"),("track","chip"),("blue","ic-blue"),("green","ic-green"),("purple","ic-purple"),("indigo","ic-indigo"),("orange","ic-orange"),("edge","line-2"),("line","line"),("hover","hover"),("notice","pick"),("solid","light"),("on_solid","on-accent"),("accent","accent-text"),("text","text"),("text2","text-2"),("text3","text-3"),("ok","latency-ok"),("mid","latency-mid"),("latency_bad","latency-bad"),("bad","bad"),("bad_soft","bad-soft"),("switch_off","switch-off"),("scroll","scroll")];
 let mut out=String::new();
 for (name,head) in [("DARK",":root[data-theme=\"dark\"] {"),("LIGHT",":root[data-theme=\"light\"] {")]{
  let b=block(head);out.push_str(&format!("pub const {name}: Palette = Palette {{\n"));
  for (field,token) in colors{let [r,g,bl,a]=color(&get(&b,token));out.push_str(&format!("    {field}: Color::rgba({r}, {g}, {bl}, {a}),\n"));}
  out.push_str("};\n");
 }
 let root=block("\n:root {");
 for (name,token) in [("OUTER_RADIUS","r-card"),("ROW_RADIUS","r-ctl"),("SEG_INSET","seg-inset"),("SEG_RADIUS","seg-radius"),("ROW_H","side-row"),("ROW_GAP","side-gap"),("SWITCH_W","side-switch-w"),("SWITCH_H","side-switch-h"),("FS_TITLE","fs-title"),("FS_META","fs-meta"),("FS_MICRO","fs-micro")]{
  let v:f32=get(&root,token).strip_suffix("px").and_then(|v|v.parse().ok()).unwrap_or_else(||panic!("--{token} must be in px"));
  out.push_str(&format!("pub const {name}: f32 = {v:?};\n"));
 }
 let dir=std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
 std::fs::write(dir.join("design_tokens.rs"),out).expect("write design tokens");
}

fn main() {
 design_tokens();
 if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("windows") && std::env::var_os("CARGO_FEATURE_DESKTOP").is_some() {
  let attrs=tauri_build::Attributes::new().windows_attributes(tauri_build::WindowsAttributes::new().window_icon_path("icons/icon.ico")).app_manifest(tauri_build::AppManifest::new().commands(&["update_recover","update_state","update_check","update_download","update_install","update_cancel","update_settings","update_handoff_reply","update_dismiss","core_request","core_restart","tray_sync","network_status","system_proxy_set","tun_set","network_service_install","network_service_uninstall","window_action","desktop_settings_get","desktop_settings_set","document_import","document_export","workspace_open","diagnostics_get","diagnostics_export","lan_addresses"]));
  println!("cargo:rerun-if-changed=icons/icon.ico");
  tauri_build::try_build(attrs).expect("Kat local IPC permissions build failed");
 }
}

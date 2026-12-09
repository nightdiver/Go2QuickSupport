fn main() {
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut res = winres::WindowsResource::new();
        res.set_icon("../../res/icon.ico")
            .set_language(winapi::um::winnt::MAKELANGID(
                winapi::um::winnt::LANG_ENGLISH,
                winapi::um::winnt::SUBLANG_ENGLISH_US,
            ))
            .set_manifest_file("../../res/manifest.xml");
        if std::env::var_os("GO2QS_VERSION").is_some() {
            res.set("CompanyName", "Go2Tec s.r.l.")
                .set("ProductName", "Go2QuickSupport")
                .set(
                    "FileDescription",
                    "Go2QuickSupport - Assistenza remota presidiata",
                )
                .set("OriginalFilename", "Go2QuickSupport.exe")
                .set(
                    "LegalCopyright",
                    "Copyright © 2026 Go2Tec s.r.l. - Licensed under AGPL-3.0",
                );
        }
        match res.compile() {
            Err(e) => {
                write!(std::io::stderr(), "{}", e).unwrap();
                std::process::exit(1);
            }
            Ok(_) => {}
        }
    }
}

// Windows 타깃일 때만 exe에 아이콘과 버전 정보 리소스를 넣는 빌드 스크립트
use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");

    // 빌드 호스트가 아니라 타깃 OS 기준으로 판별한다
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/app.ico")
        .set("ProductName", "SNI Browser")
        .set("FileDescription", "SNI Browser")
        .set("LegalCopyright", "Copyright (c) 2026 mikichat");
    res.compile()
        .expect("Windows 리소스(아이콘·버전 정보) 컴파일 실패");
}

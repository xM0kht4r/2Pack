use winres::WindowsResource;

fn main() {
    if cfg!(target_os = "windows") {
        if let Err(e) = WindowsResource::new().set_icon("resources\\icon.ico").compile() {
            println!("Error: {}", e);
        }
    }
}
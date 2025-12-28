
//////////////////////////////////////////////////

use std::path::PathBuf; 
use clap::{Parser, ValueEnum};
use colored::Colorize;
use anyhow::{Result, Context, bail};
use std::fmt;
use std::fs;
use serde::Deserialize;

use crate::pe_parser::PEFile;




///////////////////////////////////////////////////////////////
/////////////////////// Coloring & Art ////////////////////////
///////////////////////////////////////////////////////////////


pub fn init_colors() {

    #[cfg(windows)]
    {
        // Enable ANSI escape codes on Windows CMD/PowerShell
        colored::control::set_virtual_terminal(true);
    }
}




pub fn green(value: impl std::fmt::Display) -> String {
    format!("{}", value).bright_green().bold().to_string()
}

pub fn yellow(value: impl std::fmt::Display) -> String {
    format!("{}", value).yellow().to_string()
}


pub fn red(value: impl std::fmt::Display) -> String {
    format!("{}", value).red().to_string()
}

pub fn purple(value: impl std::fmt::Display) -> String {
    format!("{}", value).purple().to_string()
}

pub fn blue(value: impl std::fmt::Display) -> String {
    format!("{}", value).bright_blue().to_string()
}



pub fn art() {
    println!(
        "\n\n{}",
        r#"
 ██████╗ ██████╗  █████╗  ██████╗ ██╗  ██╗
 ╚════██╗██╔══██╗██╔══██╗██╔════╝ ██║ ██╔╝
  █████╔╝██████╔╝███████║██║   ██╗█████╔╝ 
 ██╔═══╝ ██╔═══╝ ██╔══██║██║   ██║██╔═██╗ 
 ███████╗██║     ██║  ██║╚██████╔╝██║  ██╗
 ╚══════╝╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝
        "#
        .purple()
        .bold()
    );
    println!(
        "     {} {}",
        "[>]".purple().bold(),
        "Pack. Inject. Execute.\n\n".bright_white().italic()
    );


}








///////////////////////////////////////////////////////////////
/////////////////// Arguments Parsing Logic ///////////////////
///////////////////////////////////////////////////////////////




#[derive(Parser, Debug)]
#[command(name = "2pack")]

pub struct Args {
    
    #[arg(short='i', long="input", value_name="FILE")]
    pub input_file: PathBuf,

	#[arg(short='f', long="format", value_enum, value_name="FORMAT")]
	pub format: Format,

	#[arg(short = 't', long = "template", value_enum, value_name = "TEMPLATE")]
	pub template: Template,

    #[arg(short = 'm', long = "mode", value_name = "TARGET_MODE", default_value = "local")]
    pub target_mode: TargetMode,

    #[arg(short = 'p', long = "process", value_name = "TARGET_PROCESS")]
    pub target_process: Option<String>,

}


#[derive(ValueEnum, Clone, Debug)]
pub enum TargetMode {  
    #[value(name = "local")]
    Local,

    #[value(name = "remote")]
    Remote,
}

#[derive(ValueEnum, Clone, Debug)]
pub enum Template {  
    Stomper,
    Hollower,
    Injector,
    Reflective_Loader

}

#[derive(ValueEnum, Clone, Debug)]
pub enum Format {
    DLL,
    EXE,
    SHELLCODE,
}


impl fmt::Display for TargetMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetMode::Local => write!(f, "local"),
            TargetMode::Remote => write!(f, "remote"),
        }
    }
}

impl fmt::Display for Format {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Format::DLL => write!(f, "DLL"),
			Format::EXE => write!(f, "EXE"),
			Format::SHELLCODE => write!(f, "Shellcode")
		}
	}
}


impl fmt::Display for Template {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Template::Stomper => write!(f, "stomper"),
			Template::Hollower => write!(f, "hollower"),
			Template::Injector => write!(f, "classic_injector"),
			Template::Reflective_Loader => write!(f, "reflective_loader"),


		}
	}
}






///////////////////////////////////////////////////////////////
/////////////////// Arguments Verification Logic //////////////
///////////////////////////////////////////////////////////////





const TEMPLATES_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "\\templates\\");

#[derive(Debug, Deserialize)]
pub struct TemplateInfo {
    pub name: Option<String>,
    pub target_process: Option<bool>,
    pub remote: Option<bool>,
    pub local: Option<bool>,
    pub description: Option<String>,
    pub shellcode: Option<bool>,
    pub pe: Option<bool>
}


pub fn verify_args(args: &Args) -> Result<PathBuf>{
	
	// Verifying infos

	
	// Loading templates parameters from templates/templates.info
	let templates_info = PathBuf::from(format!("{}templates.info", TEMPLATES_PATH));
	let templates: Vec<TemplateInfo> = load_templates_info(&templates_info).expect("Failed to load templates.info");
	
	let template_name = args.template.to_string().to_lowercase();

	// locate the choosen templates inside the templates.info 

	let info = templates
		.into_iter()
		.find(|t| t.name.as_ref()
		.map(|n| n.to_lowercase() == template_name)
		.unwrap_or(false));


	let info = match info {
	    Some(t) => t,
	    None => {
	        bail!("{} Template '{}' not found in templates.info!", red("[?]"),red(&args.template.to_string()));
	    
	    }
	};


	// Validating mode arguments

	match args.target_mode {
	    TargetMode::Local => {
	        if args.target_process.is_some() {
	            bail!(
	                "\n{} You cannot specify a target process in local mode!",
	                red("[?]")
	            );
	          
	        }
	    }

	    TargetMode::Remote => {
	        // For remote mode, ensure template requires a target process
	        if info.target_process.unwrap_or(false) && args.target_process.is_none() {
	            bail!(
	                "\n{} Template '{}' requires a target process for remote mode!",
	                red("[?]"),
	                red(&args.template.to_string())
	            );
	          
	        }
	    }
	}



	match args.target_mode {
		TargetMode::Local => {
			if !info.local.unwrap_or(false) {
				bail!(
                	"\n{} Template {} does not support local mode!",
                	red("[?]"),
               	 	red(&args.template.to_string()));

			}


		}

		TargetMode::Remote => {
			if !info.remote.unwrap_or(false){
				bail!(
                	"\n{} Template {} does not support remote mode!",
                	red("[?]"),
               	 	red(&args.template.to_string()));

	
			}
		}
	}


	// Validating format arguments!
	// Some templates aren't available for both shellcode and PE files :(

	match args.format{
		Format::EXE | Format::DLL => {
			if !info.pe.unwrap_or(false) {
				bail!(
                	"\n{} Template {} does not support Portable Executable files!",
                	red("[?]"),
               	 	red(&args.template.to_string()));	
			}
		}

		Format::SHELLCODE => {
			if !info.shellcode.unwrap_or(false) {
				bail!(
                	"\n{} Template {} does not support Shellcode!",
                	red("[?]"),
               	 	red(&args.template.to_string()));	
			}
		}
	}
	


	// Building template path
	let mut template_file = PathBuf::from(TEMPLATES_PATH);
	template_file.push("compiled");
	


	template_file.push(
		format!("{}_{}_{}.2pk",
			&args.target_mode.to_string(),
			match &args.format {
				Format::DLL => "dll",
				Format::EXE => "exe",
				Format::SHELLCODE => "shellcode"
			}, 
			&args.template.to_string()
			)
		);


	println!("{} Using Template file --> {}", yellow("[*]"), yellow(template_file.display()));

	
	Ok(template_file)
}


// Loading the templtaes parameters from templates.info 

pub fn load_templates_info(path: &PathBuf) -> Result<Vec<TemplateInfo>> {
    
    let content = fs::read_to_string(path)
        .with_context(|| format!("Failed to read template file '{}'", path.display()))?;
    
    let templates: Vec<TemplateInfo> = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse JSON from '{}'", path.display()))?;
    Ok(templates)
}





///////////////////////////////////////////////////////////////
//////////////////// File Processing Logic ////////////////////
///////////////////////////////////////////////////////////////




//// ----- Shellcode 

pub fn prep_shellcode(bin_path: &PathBuf) -> Result<Vec<u8>> {

	let shellcode = fs::read(bin_path)
		.with_context(|| format!("Failed to read the shellcode file: {}", red(bin_path.display())))?;

	if shellcode.is_empty() {
		bail!("Shellcode file is empty: {}", red(bin_path.display()));
	}
	println!("{} Read {} bytes of shellcode", blue("[+]"), shellcode.len());

	let shellcode_bytes = convert_ascii_hex_string_to_binary(&shellcode)?;

	Ok(shellcode_bytes)
}


// .bin shellcode files need to be convereted into binary bytes 

fn convert_ascii_hex_string_to_binary(ascii_bytes: &[u8]) -> Result<Vec<u8>> {

    let text = String::from_utf8_lossy(ascii_bytes);
    let mut bytes = Vec::new();
    let mut hex = String::with_capacity(2);
    
    for ch in text.chars() {
        if ch.is_ascii_hexdigit() {
            hex.push(ch);
            if hex.len() == 2 {
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    bytes.push(byte);
                }
                hex.clear();
            }
        } else if !hex.is_empty() {
            hex.clear();
        }
    }
    
    Ok(bytes)
}


//// ----- PE files  

pub fn prep_pe(pe_path: &PathBuf) -> Result<Vec<u8>> {

    let pe_bytes = fs::read(pe_path)
        .with_context(|| format!("Failed to read the PE file: {}", pe_path.display()))?;
    

    
    let pe =  PEFile::from_bytes(&pe_bytes)?;

   	println!("\n   Architecture         : {}", if pe.is_64bit {"64-bit"} else {"32-bit"});
    println!("   Size of Image        : {}", pe.size_of_image);
    println!("   Number of Sections   : {}", pe.sections.len());
    println!("   Sections             : ");
    
	for sec in &pe.sections {
	    println!("    + {}", String::from_utf8_lossy(&sec.Name).trim_end_matches('\0'));
	}
	
	println!("   Data directories     : {}\n", pe.data_directories.len());

    Ok(pe_bytes)
}



use anyhow::{Context, Result};

use clap::Parser;
use utils::{
    Format, Args,
    init_colors, yellow, purple, green, red, blue, art, 
    prep_shellcode, prep_pe
};



mod pe_parser;
mod encryptor;
mod builder;
mod utils;






fn main() -> Result<()> {

    // Init the colors and display the banner :)
    init_colors();
    art();

    let args = Args::parse();

    println!("{} Validating arguments ...\n", blue("[+]"));
    println!("  + Input file\t\t : {}", &args.input_file.display());
    println!("  + Format\t\t : {}", &args.format);
    println!("  + Template\t\t : {}",  &args.template);
    println!("  + Target Mode\t\t : {}",  &args.target_mode);

    match &args.target_process {
        Some(proc) => println!("  + Target Process\t : {}\n", proc),
        None => println!("  + Target Process\t : None\n", )
    };

    let template_file = utils::verify_args(&args)?;

    match args.format {

        Format::SHELLCODE => {


                println!("{} Processing shellcode file --> {}", blue("[+]"), &args.input_file.display());
            
                let shell_bytes = prep_shellcode(&args.input_file)?;

                // Encrypt the data
                let enc = encryptor::PackerEncryptor::new();

                println!("{} Encrypting shellcode ...", purple("[*]"));
                let data = enc.encrypt(&shell_bytes)?;
                
                
                let key: [u8; 32] = enc.get_key();
                let iv:  [u8; 12] = enc.get_iv();


                // Build the packed file using a template

                let build = builder::build_packed_exe(&data, args.target_process.as_deref(), &template_file, &key,&iv)?;

            }

        Format::DLL | Format::EXE => {

                println!("{} Parsing PE file --> {}", blue("[+]"), &args.input_file.display());
                let pe_bytes = prep_pe(&args.input_file)?;

                // Encrypt the data
                let enc = encryptor::PackerEncryptor::new();

                println!("{} Encrypting PE content ({} bytes) ...", purple("[*]"), &pe_bytes.len());
                let data = enc.encrypt(&pe_bytes)?;
                
                
                let key: [u8; 32] = enc.get_key();
                let iv:  [u8; 12] = enc.get_iv();


                // Build the packed file using a template

                let build = builder::build_packed_exe(&data, args.target_process.as_deref(), &template_file, &key,&iv)?;
                }
        }

    Ok(())

}

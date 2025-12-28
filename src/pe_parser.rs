
use anyhow::{bail, Result, Context};
use std::mem;
use std::path::Path;
use std::fs;
use winapi::um::winnt::*;




pub struct ImportInfo {
    pub dll_name: String,
    pub functions: Vec<ImportFunction>,
    pub first_thunk: u32,
    pub original_first_thunk: u32,
}


pub struct ImportFunction {
    pub name: Option<String>, 
    pub ordinal: Option<u16>, 
    pub rva: u32, 
}



pub struct PEFile {

    pub raw_data: Vec<u8>,
    pub dos_header: IMAGE_DOS_HEADER,
    pub is_64bit: bool,
    pub entry_point: u64,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,  
    pub size_of_image: u32,
    pub sections: Vec<IMAGE_SECTION_HEADER>,
    pub raw_section_data: Vec<Vec<u8>>,
    // both header types for flexibility
    pub nt_headers_32: Option<IMAGE_NT_HEADERS32>,
    pub nt_headers_64: Option<IMAGE_NT_HEADERS64>,
    
    // data directories for easy access
    pub data_directories: [IMAGE_DATA_DIRECTORY; 16],

    pub imports: Vec<ImportInfo>,

}







/// Main parsing logic 

impl PEFile {

    pub fn from_file <P: AsRef<Path>> (file_path: P) ->  Result<Self> {


        let f_path = file_path.as_ref();
        let raw_data = fs::read(f_path)
            .with_context(|| format!("\n[!] Failed to open the file {:?}", f_path))?;

        Self::from_bytes(&raw_data)

    }
    
    pub fn from_bytes(data: &[u8]) -> Result<Self> {

        let dos_header = unsafe { *(data.as_ptr() as *const IMAGE_DOS_HEADER) };
        if dos_header.e_magic != 0x5A4D {
            bail!("Invalid DOS signature: 0x{:04X}", dos_header.e_magic);
        }

        let nt_offset = dos_header.e_lfanew as usize;
        let signature = unsafe { *(data.as_ptr().add(nt_offset) as *const u32) };
        if signature != 0x00004550 {
            bail!("Invalid PE signature: 0x{:08X}", signature);
        }

        let file_header_offset = nt_offset + 4;
        let file_header =
            unsafe { &*(data.as_ptr().add(file_header_offset) as *const IMAGE_FILE_HEADER) };

        let optional_header_offset = file_header_offset + mem::size_of::<IMAGE_FILE_HEADER>();
        let magic = unsafe { *(data.as_ptr().add(optional_header_offset) as *const u16) };


        let (is_64bit, entry_point, image_base, size_of_image, section_alignment, file_alignment, data_directories, nt_headers_32, nt_headers_64) =
            match magic {
                0x10b => { // PE32
                    let nt_headers = unsafe { &*(data.as_ptr().add(nt_offset) as *const IMAGE_NT_HEADERS32) };
                    (
                        false,
                        nt_headers.OptionalHeader.AddressOfEntryPoint as u64,
                        nt_headers.OptionalHeader.ImageBase as u64,
                        nt_headers.OptionalHeader.SizeOfImage,
                        nt_headers.OptionalHeader.SectionAlignment,
                        nt_headers.OptionalHeader.FileAlignment,
                        nt_headers.OptionalHeader.DataDirectory,
                        Some(*nt_headers),
                        None,
                    )
                }
                0x20b => { // PE32+
                    let nt_headers = unsafe { &*(data.as_ptr().add(nt_offset) as *const IMAGE_NT_HEADERS64) };
                    (
                        true,
                        nt_headers.OptionalHeader.AddressOfEntryPoint as u64,
                        nt_headers.OptionalHeader.ImageBase,
                        nt_headers.OptionalHeader.SizeOfImage,
                        nt_headers.OptionalHeader.SectionAlignment,
                        nt_headers.OptionalHeader.FileAlignment,
                        nt_headers.OptionalHeader.DataDirectory,
                        None,
                        Some(*nt_headers),
                    )
                }
                _ => bail!("Unknown optional header magic: 0x{:04X}", magic),
            };

        // Parse sections
        let sections_offset = optional_header_offset + file_header.SizeOfOptionalHeader as usize;
        let num_sections = file_header.NumberOfSections as usize;
        let mut sections = Vec::with_capacity(num_sections);
        let section_ptr = unsafe { data.as_ptr().add(sections_offset) as *const IMAGE_SECTION_HEADER };

        for i in 0..num_sections {
            sections.push(unsafe { *section_ptr.add(i) });
        }

        // Extract raw section data
        let raw_section_data: Vec<Vec<u8>> = sections
            .iter()
            .filter_map(|section| {
                let start = section.PointerToRawData as usize;
                let size = section.SizeOfRawData as usize;
                if size == 0 || start + size > data.len() {
                    None
                } else {
                    Some(data[start..start + size].to_vec())
                }
            })
            .collect();

        // Imports
        let import_dir = if !is_64bit {
            &nt_headers_32.as_ref().unwrap().OptionalHeader.DataDirectory[1]
        } else {
            &nt_headers_64.as_ref().unwrap().OptionalHeader.DataDirectory[1]
        };

        let imports = Self::get_imports(data, &sections, import_dir.VirtualAddress, is_64bit)?;

        Ok(Self {
            raw_data: data.to_vec(),
            dos_header,
            is_64bit,
            entry_point,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            sections,
            raw_section_data,
            nt_headers_32,
            nt_headers_64,
            data_directories: nt_headers_32
                .as_ref()
                .map(|h| h.OptionalHeader.DataDirectory)
                .unwrap_or(nt_headers_64.as_ref().unwrap().OptionalHeader.DataDirectory),
            imports,
        })
    }




    //////////////////////////////////////////////////////////////
    /////////////////////// Helpers functions /////////////////////
    ///////////////////////////////////////////////////////////////


    // Helper to get the virtual size of a section
    pub fn section_virtual_size(section: &IMAGE_SECTION_HEADER) -> u32 {
        unsafe { *section.Misc.VirtualSize() }
    }


    pub fn original_first_thunk_fn(import_desc: &IMAGE_IMPORT_DESCRIPTOR) -> u32 {
        unsafe { *import_desc.u.OriginalFirstThunk() }
    }


    // Converts an RVA to a file offset using the sections table
    pub fn rva_to_file_offset(rva: u32, sections: &[IMAGE_SECTION_HEADER]) -> Result<usize> {
        for section in sections {
            let start = section.VirtualAddress;
            let size = Self::section_virtual_size(section);
            let end = start + size;
            if rva >= start && rva < end {
                let offset_in_section = rva - start;
                return Ok((section.PointerToRawData + offset_in_section) as usize);
            }
        }
        bail!("RVA 0x{:08X} not found in any section", rva)
    }

    /// Read a null terminated string from a byte slice at a given file offset
    pub fn read_c_string(data: &[u8], offset: usize) -> String {
        let mut end = offset;
        while end < data.len() && data[end] != 0 {
            end += 1;
        }
        String::from_utf8_lossy(&data[offset..end]).to_string()
    }


    pub fn get_imports(data: &[u8], sections: &[IMAGE_SECTION_HEADER], import_rva: u32, is_64bit: bool) -> Result<Vec<ImportInfo>> {
        
        let mut imports = Vec::new();
        if import_rva == 0 {
            return Ok(imports);
        }

        let import_offset = Self::rva_to_file_offset(import_rva, sections)?;

        let mut current_offset = import_offset;
        loop {
            if current_offset + mem::size_of::<IMAGE_IMPORT_DESCRIPTOR>() > data.len() {
                break;
            }

            let descriptor = unsafe {
                &*(data.as_ptr().add(current_offset) as *const IMAGE_IMPORT_DESCRIPTOR)
            };

            if descriptor.Name == 0 && descriptor.FirstThunk == 0 {
                break;
            }

            // Read DLL name
            let dll_name = Self::rva_to_file_offset(descriptor.Name, sections)
                .ok()
                .map(|off| Self::read_c_string(data, off))
                .unwrap_or_default();

            // Read functions
            let lookup_rva = if Self::original_first_thunk_fn(descriptor) != 0 {
                Self::original_first_thunk_fn(descriptor)
            } else {
                descriptor.FirstThunk
            };

            let lookup_offset = Self::rva_to_file_offset(lookup_rva, sections).unwrap_or(0);
            let mut functions = Vec::new();
            let entry_size = if is_64bit { 8 } else { 4 };
            let mut func_offset = lookup_offset;
            let entry_size = if is_64bit { 8 } else { 4 };

            let mut index = 0;

            loop {
                if func_offset + entry_size > data.len() { break; }

                let entry = if is_64bit {
                    unsafe { *(data.as_ptr().add(func_offset) as *const u64) }
                } else {
                    unsafe { *(data.as_ptr().add(func_offset) as *const u32) as u64 }
                };

                if entry == 0 { break; }

                let func_rva = descriptor.FirstThunk + (index * entry_size) as u32; // **RVA of this thunk**

                if entry & (if is_64bit { 0x8000000000000000 } else { 0x80000000 }) != 0 {
                    // Ordinal import
                    let ordinal = (entry & 0xFFFF) as u16;
                    functions.push(ImportFunction {
                        name: None,
                        ordinal: Some(ordinal),
                        rva: func_rva,
                    });
                } else {
                    // Named import
                    let name_rva = (entry & 0xFFFFFFFF) as u32;

                    // Find the section containing the name
                    let mut func_name = String::new();
                    let mut hint = 0u16;

                    for section in sections {
                        let size = unsafe { *section.Misc.VirtualSize() };
                        if name_rva >= section.VirtualAddress && name_rva < section.VirtualAddress + size {
                            let name_offset = section.PointerToRawData + (name_rva - section.VirtualAddress);
                            if (name_offset as usize) + 2 < data.len() {
                                // Read hint (first 2 bytes)
                                hint = unsafe { *(data.as_ptr().add(name_offset as usize) as *const u16) };
                                // Read null-terminated function name string
                                func_name = Self::read_c_string(data, name_offset as usize + 2);
                            }
                            break;
                        }
                    }

                    functions.push(ImportFunction {
                        name: Some(func_name),
                        ordinal: None,
                        rva: func_rva,
                    });
                }

                index += 1;
                func_offset += entry_size;
            }


            imports.push(ImportInfo {
                dll_name,
                functions,
                first_thunk: descriptor.FirstThunk,
                original_first_thunk: Self::original_first_thunk_fn(descriptor),
            });

            current_offset += mem::size_of::<IMAGE_IMPORT_DESCRIPTOR>();
        }

        Ok(imports)
    }





}

fn main() {}


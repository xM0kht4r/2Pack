

use anyhow::{anyhow, bail, Context, Result};
use rand::{RngCore, rngs::OsRng as RandOsRng};
use aes_gcm::{Aes256Gcm, Nonce, KeyInit, aead::{Aead, AeadCore, OsRng}};




pub struct PackerEncryptor {
	key: [u8; 32],
	iv: [u8; 12],
}


impl PackerEncryptor {

	pub fn new() -> Self {

		// Key and IV generation
		let mut key = [0u8; 32];
		let mut iv = [0u8; 12];

		RandOsRng.fill_bytes(&mut key);
		RandOsRng.fill_bytes(&mut iv);

		Self {key, iv}
	}


	pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
		let compressed = self.compress(data)?;

		// Create a Cipher & Nonce 
		let cipher = Aes256Gcm::new_from_slice(&self.key)
				.map_err(|e| {println!("[!] Error : {:?}", e); anyhow::anyhow!("[!] Failed to create Cipher!!")})?;

		let nonce = Nonce::from_slice(&self.iv);
		let ciphertext = cipher.encrypt(nonce, &compressed[..])
				.map_err(|e| {println!("[!] Error : {:?}", e); anyhow::anyhow!("[!] Encryption failed!!")})?;


		Ok(ciphertext)
	}

	// XOR obfuscation

	pub fn obfuscate(&self, data: &[u8]) -> Result<Vec<u8>>{

		let mut obfuscated = Vec::with_capacity(data.len());
		let xor_key: u8 = 0xAA;

		for &byte in data {
			obfuscated.push(&byte ^ xor_key)
		};

		Ok(obfuscated)
	}


	pub fn compress(&self, data: &[u8]) -> Result<Vec<u8>> {

		use flate2::write::ZlibEncoder;
		use flate2::Compression;
		use std::io::Write;

		let obfuscated = self.obfuscate(data)?;
		let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
		encoder.write_all(&obfuscated)?;
		Ok(encoder.finish()?)

	}

	// Helper functions in main
	pub fn get_key(&self) -> [u8; 32] {self.key}
	pub fn get_iv(&self) -> [u8; 12] {self.iv}



}
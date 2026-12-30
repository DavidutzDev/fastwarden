use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};

use aes::Aes256;
use cbc::cipher::{Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::Mac;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result, SymmetricKey,
    primitives::{AeadKind, HmacSha256, array, hmac, random},
    symmetric::halves,
};

const CHUNK: usize = 64 * 1024;
/// The type number, the IV and the MAC.
const HEADER: usize = 1 + 16 + 32;

/// The size a file has after encryption. The server wants it in advance.
pub fn encrypted_len(plain: u64) -> u64 {
    HEADER as u64 + (plain / 16 + 1) * 16
}

fn cbc_hmac_key(key: &SymmetricKey) -> Result<Zeroizing<[u8; 64]>> {
    match key.aead()? {
        (AeadKind::Aes256CbcHmac, bytes) => array(bytes),
        _ => Err(Error::Unsupported),
    }
}

/// Encrypts a file of any size with a 64-byte key, in memory of one chunk.
pub struct FileEncryptor {
    iv: Zeroizing<[u8; 16]>,
    cipher: cbc::Encryptor<Aes256>,
    mac: HmacSha256,
}

impl FileEncryptor {
    pub fn new(key: &SymmetricKey) -> Result<Self> {
        let key = cbc_hmac_key(key)?;
        let (enc, mac_key) = halves(&key);
        let iv = random::<16>();
        let mut mac = hmac(mac_key.as_slice());
        mac.update(iv.as_slice());
        Ok(Self {
            cipher: cbc::Encryptor::new((&*enc).into(), (&*iv).into()),
            mac,
            iv,
        })
    }

    /// The MAC stands before the data but is known only after it, so `to`
    /// must be able to go back. `progress` gets the bytes read so far.
    pub fn run(
        mut self,
        from: &mut impl Read,
        to: &mut (impl Write + Seek),
        mut progress: impl FnMut(u64),
    ) -> Result<()> {
        let start = to.stream_position().map_err(io)?;
        to.write_all(&[2]).map_err(io)?;
        to.write_all(self.iv.as_slice()).map_err(io)?;
        to.write_all(&[0; 32]).map_err(io)?;
        let mut chunk = Zeroizing::new(vec![0; CHUNK + 16]);
        let mut total = 0;
        loop {
            let read = fill(from, &mut chunk[..CHUNK])?;
            let last = read < CHUNK;
            let mut len = read;
            if last {
                let padding = 16 - read % 16;
                chunk[read..read + padding].fill(padding as u8);
                len += padding;
            }
            let (blocks, _) = Block::<Aes256>::slice_as_chunks_mut(&mut chunk[..len]);
            self.cipher.encrypt_blocks(blocks);
            self.mac.update(&chunk[..len]);
            to.write_all(&chunk[..len]).map_err(io)?;
            total += read as u64;
            progress(total);
            if last {
                break;
            }
        }
        to.seek(SeekFrom::Start(start + 17)).map_err(io)?;
        to.write_all(&self.mac.finalize().into_bytes())
            .map_err(io)?;
        to.seek(SeekFrom::End(0)).map_err(io)?;
        Ok(())
    }
}

pub struct FileDecryptor<'a>(&'a SymmetricKey);

impl<'a> FileDecryptor<'a> {
    pub fn new(key: &'a SymmetricKey) -> Self {
        Self(key)
    }

    /// Reads the file twice: nothing is written before the MAC of the whole
    /// file is known to be right.
    pub fn run(
        &self,
        from: &mut (impl Read + Seek),
        to: &mut impl Write,
        mut progress: impl FnMut(u64),
    ) -> Result<()> {
        let start = from.stream_position().map_err(io)?;
        let mut header = [0; HEADER];
        let read = fill(from, &mut header)?;
        if read < HEADER || header[0] != 2 {
            // Old files without a MAC, and COSE messages. Both are small or
            // rare enough to hold in memory.
            from.seek(SeekFrom::Start(start)).map_err(io)?;
            let mut buffer = Vec::new();
            from.read_to_end(&mut buffer).map_err(io)?;
            let plain = self.0.decrypt(&EncString::from_buffer(&buffer)?)?;
            return to.write_all(&plain).map_err(io);
        }
        let key = cbc_hmac_key(self.0).map_err(|_| Error::WrongKey)?;
        let (enc, mac_key) = halves(&key);
        let iv: [u8; 16] = header[1..17].try_into().expect("the length is fixed");

        let mut mac = hmac(mac_key.as_slice());
        mac.update(&iv);
        let mut chunk = Zeroizing::new(vec![0; CHUNK]);
        let mut len = 0u64;
        loop {
            let read = fill(from, &mut chunk)?;
            mac.update(&chunk[..read]);
            len += read as u64;
            if read < CHUNK {
                break;
            }
        }
        if len == 0 || !len.is_multiple_of(16) {
            return Err(Error::Malformed);
        }
        mac.verify_slice(&header[17..]).map_err(|_| Error::Mac)?;

        from.seek(SeekFrom::Start(start + HEADER as u64))
            .map_err(io)?;
        let mut cipher = cbc::Decryptor::<Aes256>::new((&*enc).into(), (&iv).into());
        let mut done = 0u64;
        while done < len {
            let want = usize::try_from(len - done).map_or(CHUNK, |rest| rest.min(CHUNK));
            if fill(from, &mut chunk[..want])? != want {
                return Err(Error::Io);
            }
            let (blocks, _) = Block::<Aes256>::slice_as_chunks_mut(&mut chunk[..want]);
            cipher.decrypt_blocks(blocks);
            done += want as u64;
            let kept = if done == len {
                crate::primitives::unpad(&chunk[..want])?.len()
            } else {
                want
            };
            to.write_all(&chunk[..kept]).map_err(io)?;
            progress(done);
        }
        Ok(())
    }
}

fn io(_: std::io::Error) -> Error {
    Error::Io
}

/// Reads until the buffer is full or the input ends.
fn fill(from: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut len = 0;
    while len < buffer.len() {
        match from.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(read) => len += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Io),
        }
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn encrypt(key: &SymmetricKey, plain: &[u8]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        FileEncryptor::new(key)
            .unwrap()
            .run(&mut &plain[..], &mut out, |_| ())
            .unwrap();
        out.into_inner()
    }

    fn decrypt(key: &SymmetricKey, sealed: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let done = FileDecryptor::new(key).run(&mut Cursor::new(sealed), &mut out, |_| ());
        assert!(done.is_ok() || out.is_empty(), "wrote before the check");
        done.map(|()| out)
    }

    #[test]
    fn streams_and_memory_agree() {
        let key = SymmetricKey::generate();
        for len in [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 5] {
            let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = encrypt(&key, &plain);
            assert_eq!(sealed.len() as u64, encrypted_len(len as u64));
            assert_eq!(decrypt(&key, &sealed).unwrap(), plain);
            let whole = key
                .decrypt(&EncString::from_buffer(&sealed).unwrap())
                .unwrap();
            assert_eq!(*whole, plain);
            assert_eq!(
                decrypt(&key, &key.encrypt(&plain).unwrap().to_buffer()).unwrap(),
                plain
            );
        }
    }

    #[test]
    fn changes_are_noticed() {
        let key = SymmetricKey::generate();
        let sealed = encrypt(&key, &[5; 100]);
        for position in [1, 20, 60, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[position] ^= 1;
            assert_eq!(decrypt(&key, &changed), Err(Error::Mac));
        }
        assert!(decrypt(&key, &sealed[..sealed.len() - 16]).is_err());
        assert!(decrypt(&key, &sealed[..30]).is_err());
        assert!(decrypt(&key, &[]).is_err());
        assert!(decrypt(&SymmetricKey::generate(), &sealed).is_err());
    }
}

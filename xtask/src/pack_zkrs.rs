// Copyright 2026 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{
    fs::File,
    path::{Path, PathBuf},
};

use clap::Parser;
use liblzma::{
    stream::{Check, Filters, LzmaOptions, Stream},
    write::XzEncoder,
};
use risc0_circuit_keccak::KECCAK_PO2_RANGE;

const XZ_COMPRESS_LEVEL: u32 = 9;
const KECCAK_XZ_COMPRESS_LEVEL: u32 = 3;

/// Pack a directory of recursion programs (zkrs) into the zkrs crates.
///
/// Lifts go to `risc0-circuit-recursion-zkrs` and everything else to
/// `risc0-circuit-recursion-control-zkrs`, each as one `src/zkrs.tar.xz`.
#[derive(Parser)]
pub struct PackZkrs {
    /// Directory holding the `.zkr` files, e.g. an unpacked `recursion_zkr.zip`.
    src_dir: PathBuf,
    /// Directory holding the Keccak lift `.zkr` files, to compress into the Keccak circuit crate.
    #[arg(long)]
    keccak_dir: Option<PathBuf>,
}

impl PackZkrs {
    pub fn run(&self) {
        let mut zkrs: Vec<PathBuf> = std::fs::read_dir(&self.src_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "zkr"))
            .collect();
        // Each povw zkr is a near-identical twin of its non-povw zkr. Keeping
        // twins adjacent lets xz find the shared bytes within its dictionary,
        // which roughly halves the size of the lifts tarball.
        zkrs.sort_by_cached_key(|path| {
            let name = file_name(path);
            (name.replace("_povw", ""), name.to_string())
        });

        let (lifts, control): (Vec<_>, Vec<_>) = zkrs
            .iter()
            .partition(|path| file_name(path).starts_with("lift_"));

        let pwd = std::env::current_dir().unwrap();
        let keccak: Vec<(File, PathBuf)> = match &self.keccak_dir {
            Some(keccak_dir) => KECCAK_PO2_RANGE
                .map(|po2| {
                    let name = format!("keccak_lift_{po2}.zkr");
                    (
                        File::open(keccak_dir.join(&name)).unwrap(),
                        pwd.join(format!("risc0/circuit/keccak/src/prove/{name}.xz")),
                    )
                })
                .collect(),
            None => Vec::new(),
        };

        // Every output replaces its tracked file only once all are written, so a failure leaves
        // the tracked files untouched.
        let mut written = vec![
            create_tar_xz(&pwd.join("risc0/circuit/recursion-zkrs/src"), &lifts),
            create_tar_xz(
                &pwd.join("risc0/circuit/recursion-control-zkrs/src"),
                &control,
            ),
        ];
        for (mut src, dst) in keccak {
            tracing::info!("Writing {}", dst.display());
            let stream = xz_stream(KECCAK_XZ_COMPRESS_LEVEL);
            let mut xz = XzEncoder::new_stream(File::create(staged(&dst)).unwrap(), stream);
            std::io::copy(&mut src, &mut xz).unwrap();
            xz.finish().unwrap();
            written.push(dst);
        }
        for dst in written {
            std::fs::rename(staged(&dst), &dst).unwrap();
        }
    }
}

/// Where an output is written before it replaces `dst`.
fn staged(dst: &Path) -> PathBuf {
    dst.with_file_name(format!("{}.tmp", file_name(dst)))
}

fn file_name(path: &Path) -> &str {
    path.file_name().unwrap().to_str().unwrap()
}

fn create_tar_xz(tar_xz_parent: &Path, files: &[&PathBuf]) -> PathBuf {
    let dst = tar_xz_parent.join("zkrs.tar.xz");
    tracing::info!("Writing {} zkrs to {}", files.len(), dst.display());
    let stream = xz_stream(XZ_COMPRESS_LEVEL);
    let mut tar = tar::Builder::new(XzEncoder::new_stream(
        File::create(staged(&dst)).unwrap(),
        stream,
    ));
    for file in files {
        let data = File::open(file).unwrap();
        // Fixed metadata so that packing the same zkrs gives the same bytes.
        let mut header = tar::Header::new_gnu();
        header.set_size(data.metadata().unwrap().len());
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        tar.append_data(&mut header, file_name(file), data).unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap();
    dst
}

fn xz_stream(preset: u32) -> Stream {
    // Adjacent recursion instructions have 23 u32 control columns. XZ's
    // reversible delta filter compares bytes in the same column in adjacent rows.
    const ROW_BYTES: u8 = 23 * 4;
    let mut filters = Filters::new();
    filters.delta_properties(&[ROW_BYTES - 1]).unwrap();
    filters.lzma2(&LzmaOptions::new_preset(preset).unwrap());
    Stream::new_stream_encoder(&filters, Check::Crc64).unwrap()
}

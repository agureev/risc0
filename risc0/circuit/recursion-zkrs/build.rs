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

use std::{fmt::Write as _, fs::File, io::Read as _, path::Path};

use liblzma::{
    stream::{Check, Filters, LzmaOptions, Stream},
    write::XzEncoder,
};

const XZ_COMPRESS_LEVEL: u32 = 3;

const TAR_XZ_PATH: &str = "src/zkrs.tar.xz";

fn main() {
    let mut tar = tar::Archive::new(liblzma::read::XzDecoder::new_parallel(
        std::fs::File::open(TAR_XZ_PATH).unwrap(),
    ));
    println!("cargo:rerun-if-changed={TAR_XZ_PATH}");

    let out_dir_str = std::env::var_os("OUT_DIR").unwrap();
    let out_dir = Path::new(&out_dir_str);
    let mut output = String::new();

    writeln!(
        &mut output,
        "pub static ZKRS: phf::Map<&'static str, (&'static [u8], usize)> = phf::phf_map! {{"
    )
    .unwrap();

    std::thread::scope(|scope| {
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let entry_path = entry.path().unwrap();
            let str_name = entry_path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let size = entry.size();
            writeln!(
                &mut output,
                "\"{str_name}\" => (include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{str_name}.xz\")), {size}),"
            )
            .unwrap();

            let mut entry_data = vec![];
            entry.read_to_end(&mut entry_data).unwrap();

            scope.spawn(move || {
                // A recursion instruction is a row of 23 u32s. Consecutive
                // instructions often repeat the value in the same column.
                let mut filters = Filters::new();
                filters.delta_properties(&[23 * 4 - 1]).unwrap();
                filters.lzma2(&LzmaOptions::new_preset(XZ_COMPRESS_LEVEL).unwrap());
                let stream = Stream::new_stream_encoder(&filters, Check::Crc64).unwrap();
                let mut encoder = XzEncoder::new_stream(
                    File::create(out_dir.join(format!("{str_name}.xz"))).unwrap(),
                    stream,
                );
                std::io::copy(&mut &entry_data[..], &mut encoder).unwrap();
                encoder.finish().unwrap();
            });
        }
    });

    writeln!(&mut output, "}};").unwrap();

    std::fs::write(out_dir.join("zkr_table.rs"), &output).unwrap();
}

pub mod lms;

use std::io::{self};

fn main() -> io::Result<()> {
    let mut priv_key = lms::lms_priv_key::new();

    priv_key.generate_priv_key(lms::NETOS_LMOTS_SHA256_N32_W1,
                               lms::NETOS_LMS_SHA256_M32_H5,
                               "lms.bin")?;

    Ok(())
}

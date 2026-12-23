use std::time::Instant;

pub fn time_ms(mut op: impl FnMut() -> Result<(), atlas_repo::Error>) -> Result<u128, String> {
    let started = Instant::now();
    op().map_err(|err| err.to_string())?;
    Ok(started.elapsed().as_millis())
}

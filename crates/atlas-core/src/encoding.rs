use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::Error;

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    cbor2::to_canonical_vec(value).map_err(|err| Error::Encode(err.to_string()))
}

pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T, Error> {
    cbor2::validate_slice(bytes).map_err(|_| Error::Malformed)?;

    let value: cbor2::Value =
        cbor2::from_slice(bytes).map_err(|err| Error::Decode(err.to_string()))?;
    let canonical =
        cbor2::to_canonical_vec(&value).map_err(|err| Error::Encode(err.to_string()))?;
    if canonical != bytes {
        return Err(Error::NonCanonical);
    }

    let decoded: T = cbor2::from_slice(bytes).map_err(|err| Error::Decode(err.to_string()))?;
    let reencoded = encode(&decoded)?;
    if reencoded != bytes {
        return Err(Error::NonCanonical);
    }
    Ok(decoded)
}

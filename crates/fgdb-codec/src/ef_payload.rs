//! Canonical scalar Elias-Fano payload bytes, independent of durable framing.
//!
//! The owner frames the entry count and maximum; those determine the unique
//! low-bit width and exact payload length. Bytes are little-endian packed low
//! words followed by unary-high words. Padding bits MUST be zero. The derived
//! select directory is rebuilt by the existing scalar kernel, not persisted.
//! No object kind, codec registry number, checksum or authorization is assigned
//! here. This is the payload seam, not an alternative Elias-Fano query engine.

use crate::elias_fano::{EliasFano, EliasFanoError};
use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EfPayloadLimits {
    pub max_entries: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EfPayloadError {
    EntryLimit { count: usize, limit: usize },
    ByteLimit { bytes: usize, limit: usize },
    SizeOverflow,
    Length { expected: usize, found: usize },
    NonzeroPadding,
    InvalidMaximum,
    InvalidHighBits,
    AllocationFailed,
    Scalar(EliasFanoError),
}

impl fmt::Display for EfPayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Elias-Fano payload: {self:?}")
    }
}

impl std::error::Error for EfPayloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Scalar(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Layout {
    width: u32,
    low_bits: usize,
    low_words: usize,
    high_bits: usize,
    high_words: usize,
    bytes: usize,
}

fn layout(count: usize, maximum: u64, limits: EfPayloadLimits) -> Result<Layout, EfPayloadError> {
    if count > limits.max_entries {
        return Err(EfPayloadError::EntryLimit {
            count,
            limit: limits.max_entries,
        });
    }
    u32::try_from(count).map_err(|_| EfPayloadError::SizeOverflow)?;
    if count == 0 {
        if maximum != 0 {
            return Err(EfPayloadError::InvalidMaximum);
        }
        return Ok(Layout {
            width: 0,
            low_bits: 0,
            low_words: 0,
            high_bits: 0,
            high_words: 0,
            bytes: 0,
        });
    }
    let ratio = maximum / count as u64;
    let width = if ratio == 0 {
        0
    } else {
        u64::BITS - 1 - ratio.leading_zeros()
    };
    let low_bits = count
        .checked_mul(width as usize)
        .ok_or(EfPayloadError::SizeOverflow)?;
    let high_bits = (maximum >> width)
        .checked_add(count as u64)
        .and_then(|bits| usize::try_from(bits).ok())
        .ok_or(EfPayloadError::SizeOverflow)?;
    let low_words = low_bits.div_ceil(64);
    let high_words = high_bits.div_ceil(64);
    let bytes = low_words
        .checked_add(high_words)
        .and_then(|words| words.checked_mul(8))
        .ok_or(EfPayloadError::SizeOverflow)?;
    if bytes > limits.max_bytes {
        return Err(EfPayloadError::ByteLimit {
            bytes,
            limit: limits.max_bytes,
        });
    }
    Ok(Layout {
        width,
        low_bits,
        low_words,
        high_bits,
        high_words,
        bytes,
    })
}

pub fn encoded_len(
    count: usize,
    maximum: u64,
    limits: EfPayloadLimits,
) -> Result<usize, EfPayloadError> {
    Ok(layout(count, maximum, limits)?.bytes)
}

fn word(bytes: &[u8], index: usize) -> u64 {
    u64::from_le_bytes(
        bytes[index * 8..index * 8 + 8]
            .try_into()
            .expect("bounded EF word"),
    )
}

fn mask(width: u32) -> u64 {
    if width == 0 { 0 } else { (1u64 << width) - 1 }
}

/// Encode the existing immutable scalar representation, without changing its
/// identity-independent value sequence. The caller owns count/max framing.
pub fn encode(encoded: &EliasFano, limits: EfPayloadLimits) -> Result<Vec<u8>, EfPayloadError> {
    let plan = layout(encoded.len(), encoded.max_value().unwrap_or(0), limits)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(plan.bytes)
        .map_err(|_| EfPayloadError::AllocationFailed)?;
    encode_to(encoded, limits, |part| {
        bytes.extend_from_slice(part);
        Ok::<_, EfPayloadError>(())
    })?;
    Ok(bytes)
}

/// Emit the same canonical payload as [`encode`] without allocating a payload
/// buffer or decoding the immutable column. Admission precedes the first
/// callback; each borrowed chunk contains at most 4096 bytes. A callback
/// failure stops emission immediately, allowing owners to enforce live
/// cancellation while hashing or writing large columns.
pub fn encode_to<E: From<EfPayloadError>>(
    encoded: &EliasFano,
    limits: EfPayloadLimits,
    mut emit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let plan = layout(encoded.len(), encoded.max_value().unwrap_or(0), limits)?;
    let (low, high) = encoded.payload_words();
    let found = low
        .len()
        .checked_add(high.len())
        .and_then(|words| words.checked_mul(8))
        .ok_or(EfPayloadError::SizeOverflow)?;
    if low.len() != plan.low_words || high.len() != plan.high_words {
        return Err(EfPayloadError::Length {
            expected: plan.bytes,
            found,
        }
        .into());
    }
    let mut bytes = [0u8; 4096];
    for words in [low, high] {
        for chunk in words.chunks(bytes.len() / 8) {
            for (word, target) in chunk.iter().zip(bytes.as_chunks_mut::<8>().0) {
                target.copy_from_slice(&word.to_le_bytes());
            }
            emit(&bytes[..chunk.len() * 8])?;
        }
    }
    Ok(())
}

fn validate_padding(
    bytes: &[u8],
    base: usize,
    bits: usize,
    words: usize,
) -> Result<(), EfPayloadError> {
    if words != 0 && !bits.is_multiple_of(64) && word(bytes, base + words - 1) >> (bits % 64) != 0 {
        return Err(EfPayloadError::NonzeroPadding);
    }
    Ok(())
}

fn copy_words(bytes: &[u8]) -> Result<Vec<u64>, EfPayloadError> {
    let (words, tail) = bytes.as_chunks::<8>();
    debug_assert!(tail.is_empty());
    let mut result = Vec::new();
    result
        .try_reserve_exact(words.len())
        .map_err(|_| EfPayloadError::AllocationFailed)?;
    result.extend(words.iter().copied().map(u64::from_le_bytes));
    Ok(result)
}

/// Validate the canonical packed sequence in place, then retain its words and
/// rebuild the scalar select directory. Decoding needs no unpacked offset array.
pub fn decode(
    bytes: &[u8],
    count: usize,
    maximum: u64,
    limits: EfPayloadLimits,
) -> Result<EliasFano, EfPayloadError> {
    let plan = layout(count, maximum, limits)?;
    if bytes.len() != plan.bytes {
        return Err(EfPayloadError::Length {
            expected: plan.bytes,
            found: bytes.len(),
        });
    }
    validate_padding(bytes, 0, plan.low_bits, plan.low_words)?;
    validate_padding(bytes, plan.low_words, plan.high_bits, plan.high_words)?;
    let mut index = 0;
    let mut previous = 0;
    let mut first_decrease = None;
    for high_word in 0..plan.high_words {
        let mut remaining = word(bytes, plan.low_words + high_word);
        while remaining != 0 {
            if index == count {
                return Err(EfPayloadError::InvalidHighBits);
            }
            let position = high_word * 64 + remaining.trailing_zeros() as usize;
            remaining &= remaining - 1;
            let high = position
                .checked_sub(index)
                .ok_or(EfPayloadError::InvalidHighBits)?;
            let low = if plan.width == 0 {
                0
            } else {
                let offset = index * plan.width as usize;
                let shift = offset % 64;
                let mut value = word(bytes, offset / 64) >> shift;
                if shift + plan.width as usize > 64 {
                    value |= word(bytes, offset / 64 + 1) << (64 - shift);
                }
                value & mask(plan.width)
            };
            let wide = ((high as u128) << plan.width) | u128::from(low);
            if wide > u128::from(maximum) {
                return Err(EfPayloadError::InvalidMaximum);
            }
            let current = wide as u64;
            if current < previous && first_decrease.is_none() {
                first_decrease = Some(EliasFanoError::NotMonotone {
                    index,
                    previous,
                    current,
                });
            }
            previous = current;
            index += 1;
        }
    }
    if index != count {
        return Err(EfPayloadError::InvalidHighBits);
    }
    if previous != maximum {
        return Err(EfPayloadError::InvalidMaximum);
    }
    if let Some(error) = first_decrease {
        return Err(EfPayloadError::Scalar(error));
    }
    let (low, high) = bytes.split_at(plan.low_words * 8);
    EliasFano::from_validated_words(
        count,
        maximum,
        plan.width as u8,
        plan.high_bits,
        copy_words(low)?,
        copy_words(high)?,
    )
    .map_err(EfPayloadError::Scalar)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elias_fano::EntryLimit;

    fn limits() -> EfPayloadLimits {
        EfPayloadLimits {
            max_entries: 10000,
            max_bytes: 100000,
        }
    }

    #[test]
    fn golden_unary_high_word_and_zero_padding() {
        let scalar = EliasFano::try_new(&[0, 1, 1, 3], EntryLimit::new(4)).unwrap();
        assert_eq!(encode(&scalar, limits()).unwrap(), 0x4du64.to_le_bytes());
        assert_eq!(
            decode(&0x4du64.to_le_bytes(), 4, 3, limits()).unwrap(),
            scalar
        );
        assert!(matches!(
            decode(&0xcdu64.to_le_bytes(), 4, 3, limits()),
            Err(EfPayloadError::NonzeroPadding)
        ));
    }

    #[test]
    fn extreme_and_repeated_sequences_have_one_round_trip() {
        for values in [
            vec![],
            vec![0],
            vec![u64::MAX],
            vec![0, u64::MAX],
            vec![42; 1025],
            (0..1000).collect(),
        ] {
            let scalar = EliasFano::try_new(&values, EntryLimit::new(values.len())).unwrap();
            let payload = encode(&scalar, limits()).unwrap();
            let decoded = decode(
                &payload,
                values.len(),
                values.last().copied().unwrap_or(0),
                limits(),
            )
            .unwrap();
            assert_eq!(decoded, scalar);
            assert_eq!(encode(&decoded, limits()).unwrap(), payload);
        }
    }

    #[test]
    fn exact_count_length_and_maximum_are_not_hints() {
        assert!(decode(&[], 0, 1, limits()).is_err());
        assert!(decode(&[0], 0, 0, limits()).is_err());
        assert!(decode(&[0; 7], 1, 0, limits()).is_err());
        assert!(decode(&[0; 8], 1, 0, limits()).is_err());
        assert!(decode(&3u64.to_le_bytes(), 1, 1, limits()).is_err());
        assert!(decode(&1u64.to_le_bytes(), 1, 1, limits()).is_err());
    }

    #[test]
    fn packed_low_values_must_be_monotone_within_each_high_bucket() {
        // Three values with a framed maximum of 32 use three low bits each.
        // Both first values have high zero, so 3 followed by 1 is a decrease.
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&11u64.to_le_bytes());
        bytes[8..].copy_from_slice(&0x43u64.to_le_bytes());
        assert_eq!(
            decode(&bytes, 3, 32, limits()),
            Err(EfPayloadError::Scalar(EliasFanoError::NotMonotone {
                index: 1,
                previous: 3,
                current: 1,
            }))
        );
        // The declared maximum and the unary count are framing errors and
        // still take precedence over an earlier decrease.
        bytes[8..].copy_from_slice(&0x23u64.to_le_bytes());
        assert_eq!(
            decode(&bytes, 3, 32, limits()),
            Err(EfPayloadError::InvalidMaximum)
        );
        bytes[8..].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            decode(&bytes, 3, 32, limits()),
            Err(EfPayloadError::InvalidHighBits)
        );
    }

    #[test]
    fn padding_in_the_low_vector_is_rejected() {
        let scalar = EliasFano::try_new(&[u64::MAX], EntryLimit::new(1)).unwrap();
        let mut bytes = encode(&scalar, limits()).unwrap();
        bytes[7] |= 0x80; // one value uses 63 low bits, not 64
        assert!(matches!(
            decode(&bytes, 1, u64::MAX, limits()),
            Err(EfPayloadError::NonzeroPadding)
        ));
    }

    #[test]
    fn byte_and_entry_limits_precede_materialization() {
        let scalar = EliasFano::try_new(&[7], EntryLimit::new(1)).unwrap();
        let payload = encode(&scalar, limits()).unwrap();
        assert!(matches!(
            encode(
                &scalar,
                EfPayloadLimits {
                    max_entries: 0,
                    ..limits()
                }
            ),
            Err(EfPayloadError::EntryLimit { .. })
        ));
        assert!(matches!(
            decode(
                &payload,
                1,
                7,
                EfPayloadLimits {
                    max_bytes: payload.len() - 1,
                    ..limits()
                }
            ),
            Err(EfPayloadError::ByteLimit { .. })
        ));
        assert!(
            decode(
                &payload,
                1,
                7,
                EfPayloadLimits {
                    max_bytes: payload.len(),
                    ..limits()
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn deterministic_generated_sequences_round_trip_across_word_boundaries() {
        let mut seed = 0x243f_6a88_85a3_08d3u64;
        for count in 0..256 {
            let mut values = Vec::new();
            for _ in 0..count {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                values.push(seed >> (count % 64));
            }
            values.sort_unstable();
            let scalar = EliasFano::try_new(&values, EntryLimit::new(count)).unwrap();
            let bytes = encode(&scalar, limits()).unwrap();
            assert_eq!(
                decode(&bytes, count, values.last().copied().unwrap_or(0), limits()).unwrap(),
                scalar
            );
        }
    }

    #[test]
    fn streaming_words_match_an_independent_bitwise_payload_oracle() {
        // Build the specified bit vectors directly from logical values. This
        // oracle does not inspect scalar storage, call select, or use layout.
        fn expected(values: &[u64]) -> Vec<u8> {
            if values.is_empty() {
                return Vec::new();
            }
            let maximum = *values.last().unwrap();
            let ratio = maximum / values.len() as u64;
            let width = if ratio == 0 {
                0
            } else {
                ratio.ilog2() as usize
            };
            let low_bytes = (values.len() * width).div_ceil(64) * 8;
            let high_bits = (maximum >> width) as usize + values.len();
            let mut bytes = vec![0; low_bytes + high_bits.div_ceil(64) * 8];
            for (index, value) in values.iter().copied().enumerate() {
                for bit in 0..width {
                    if value & (1 << bit) != 0 {
                        let at = index * width + bit;
                        bytes[at / 8] |= 1 << (at % 8);
                    }
                }
                let at = (value >> width) as usize + index;
                bytes[low_bytes + at / 8] |= 1 << (at % 8);
            }
            bytes
        }
        let mut cases = vec![vec![], vec![0], vec![u64::MAX], vec![0, u64::MAX]];
        for count in [1, 63, 64, 65, 1025, 8193] {
            cases.push(vec![42; count]);
            cases.push((0..count).map(|index| (index as u64) << 40).collect());
        }
        for values in cases {
            let scalar = EliasFano::try_new(&values, EntryLimit::new(values.len())).unwrap();
            let mut payload = Vec::new();
            encode_to(&scalar, limits(), |part| {
                assert!(!part.is_empty() && part.len() <= 4096);
                payload.extend_from_slice(part);
                Ok::<_, EfPayloadError>(())
            })
            .unwrap();
            assert_eq!(payload, expected(&values));
            assert_eq!(encode(&scalar, limits()).unwrap(), payload);
        }
    }

    #[test]
    fn streaming_payload_admits_before_output_and_stops_at_sink_failure() {
        let values: Vec<_> = (0..8193).map(|index| (index as u64) << 40).collect();
        let scalar = EliasFano::try_new(&values, EntryLimit::new(values.len())).unwrap();
        let required = encoded_len(values.len(), *values.last().unwrap(), limits()).unwrap();
        for denied in [
            EfPayloadLimits {
                max_entries: values.len() - 1,
                ..limits()
            },
            EfPayloadLimits {
                max_bytes: required - 1,
                ..limits()
            },
        ] {
            assert!(
                encode_to(&scalar, denied, |_| -> Result<(), EfPayloadError> {
                    panic!("a refused payload must not emit bytes")
                })
                .is_err()
            );
        }
        for stop in [1, 2, 3] {
            let mut calls = 0;
            assert_eq!(
                encode_to(&scalar, limits(), |_| {
                    calls += 1;
                    if calls == stop {
                        Err(EfPayloadError::InvalidHighBits)
                    } else {
                        Ok(())
                    }
                }),
                Err(EfPayloadError::InvalidHighBits)
            );
            assert_eq!(calls, stop);
        }
    }
}

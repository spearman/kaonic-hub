//! Uncoded radio frames (the `binary-coder` feature): `kaonic-net`'s 16-byte header and the
//! data, with the checks it leaves out. Nothing else catches a damaged frame: the chip's FCS
//! is off for the mesh, and without LDPC there is no parity check.

use kaonic_frame::frame::Frame;
use kaonic_net::coder::{BinaryPacketCoder, PacketCoder};
use kaonic_net::error::NetworkError;
use kaonic_net::packet::{HEADER_SIZE, Packet};

use crate::radio::FRAME_SIZE;

/// The longest frame the transceiver sends: its frame length field is 11 bits.
const MAX_FRAME: usize = 2047;

#[derive(Clone, Copy, Debug, Default)]
pub struct CheckedCoder;

impl CheckedCoder {
    pub fn new() -> Self {
        Self
    }
}

impl PacketCoder<FRAME_SIZE> for CheckedCoder {
    /// Segments are cut to this, so every frame fits [`MAX_FRAME`].
    const MAX_PAYLOAD_SIZE: usize = MAX_FRAME - HEADER_SIZE;

    fn encode(&mut self, input: &Packet<FRAME_SIZE>, output: &mut Frame<FRAME_SIZE>) -> Result<(), NetworkError> {
        BinaryPacketCoder::new().encode(input, output)
    }

    /// A frame too short for the header, or whose data does not match the header's length and
    /// CRC-32, is corrupt.
    fn decode(&mut self, input: &Frame<FRAME_SIZE>, output: &mut Packet<FRAME_SIZE>) -> Result<(), NetworkError> {
        let data = input.as_slice().len().checked_sub(HEADER_SIZE).ok_or(NetworkError::CorruptedData)?;
        BinaryPacketCoder::new().decode(input, output)?;
        if usize::from(output.header().len()) > data || !output.validate() {
            return Err(NetworkError::CorruptedData);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use kaonic_frame::frame::FrameSegment;
    use rand::rngs::OsRng;

    use super::*;
    use crate::iface::{RadioNetwork, SEGMENTS};

    #[test]
    fn frames_carry_a_full_frame_of_data_and_damaged_ones_are_rejected() {
        let data: Vec<u8> = (0..CheckedCoder::MAX_PAYLOAD_SIZE + 100).map(|n| n as u8).collect();
        let mut frames = [Frame::<FRAME_SIZE>::new(); SEGMENTS];
        let sent = RadioNetwork::new(CheckedCoder).transmit(&data, OsRng, &mut frames).unwrap().to_vec();
        assert_eq!(sent.len(), 2, "{} bytes take two frames", data.len());
        assert_eq!(sent[0].as_slice().len(), MAX_FRAME);

        let mut receiver = RadioNetwork::new(CheckedCoder);
        let mut assembled = FrameSegment::<FRAME_SIZE, SEGMENTS>::new();
        for frame in &sent {
            receiver.receive(0, frame).unwrap();
        }
        assert_eq!(receiver.process(0, &mut assembled).unwrap().as_slice(), &data[..]);

        // A bit flipped in the data, in the header's length (bytes 10-11) or in its CRC
        // (bytes 12-15), or a frame cut short of a header: corrupt.
        let damaged = |index: usize| {
            let mut frame = sent[1];
            frame.as_slice_mut()[index] ^= 0x01;
            frame
        };
        let mut short = Frame::<FRAME_SIZE>::new();
        short.copy_from_slice(&sent[1].as_slice()[..HEADER_SIZE - 1]);
        for frame in [damaged(HEADER_SIZE + 5), damaged(11), damaged(13), short] {
            assert!(matches!(RadioNetwork::new(CheckedCoder).receive(0, &frame), Err(NetworkError::CorruptedData)));
        }
    }
}

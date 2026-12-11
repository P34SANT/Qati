use crate::packet::SharedPayload;
use crate::stream::seqnum::SeqNum;

#[kani::proof]
fn proof_seqnum_ord_antisymmetry_and_distance() {
    let raw_a: u32 = kani::any();
    let raw_b: u32 = kani::any();
    let a = SeqNum(raw_a);
    let b = SeqNum(raw_b);
    assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
    assert_eq!(a.distance(b), b.distance(a));
    assert!(a.distance(b) <= 0x8000_0000);
}

#[kani::proof]
fn proof_seqnum_in_window_wraparound() {
    let base: u32 = kani::any();
    let offset: u32 = kani::any();
    let win_len: u32 = kani::any();
    let seq = SeqNum(base) + offset;
    assert_eq!(seq.in_window(SeqNum(base), win_len), offset < win_len);
}

#[kani::proof]
#[kani::unwind(17)]
fn proof_shared_payload_advance_truncate() {
    let data: [u8; 16] = kani::any();
    let adv: usize = kani::any();
    let trunc: usize = kani::any();
    let mut sp = SharedPayload::from_slice(&data);
    sp.advance(adv);
    assert!(sp.len() <= 16);
    assert_eq!(sp.is_empty(), sp.len() == 0);
    let len_after_adv = sp.len();
    sp.truncate(trunc);
    assert_eq!(sp.len(), len_after_adv.min(trunc));
    let expected_start = adv.min(16);
    assert_eq!(sp.as_slice(), &data[expected_start..expected_start + sp.len()]);
}

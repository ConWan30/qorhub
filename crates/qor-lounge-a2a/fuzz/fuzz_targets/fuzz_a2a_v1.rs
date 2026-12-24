#![no_main]
// QorLounge A2A v1.0 governance metadata boundary: extension negotiation,
// Agent Card canonicalization, SoD policy/commit validation, and swarm
// taint parsing must never panic on arbitrary bytes.
use libfuzzer_sys::fuzz_target;
use qor_lounge_a2a::agent_card::canonical_card_bytes;
use qor_lounge_a2a::extension::{advertises_required_governance, negotiate_extension};
use qor_lounge_a2a::sod_gate::{
    action_digest, check_policy_root_overlap, is_high_risk, path_glob_match, validate_lounge,
    validate_sod_policy,
};
use qor_lounge_a2a::swarm_taint::{
    check_hop_depth, join_swarm_taint, tier_rank, validate_swarm_taint,
};
use qor_lounge_a2a::EXTENSION_URI;
use qor_verify_core::jcs::parse_strict;

fuzz_target!(|data: &[u8]| {
    if let Ok(val) = parse_strict(data) {
        let _ = canonical_card_bytes(&val);
        let _ = advertises_required_governance(&val);
        let supported = vec![EXTENSION_URI.to_string()];
        let _ = negotiate_extension(&val, &supported, None);
        let _ = negotiate_extension(&val, &supported, Some(&supported));
        let _ = validate_lounge(&val);
        let _ = validate_sod_policy(&val);
        let _ = check_policy_root_overlap(&val);
        let _ = validate_swarm_taint(&val);
        let _ = action_digest(&val);
        let _ = is_high_risk(&val, &val);
        let _ = join_swarm_taint(&val, &val);
        let _ = check_hop_depth(0, &val);
    }

    if let Ok(text) = core::str::from_utf8(data) {
        let _ = tier_rank(text);
        let mut mid = text.len() / 2;
        while !text.is_char_boundary(mid) {
            mid -= 1;
        }
        let (a, b) = text.split_at(mid);
        let _ = path_glob_match(a, b);
    }
});

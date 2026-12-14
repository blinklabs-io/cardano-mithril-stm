//! Generate test vectors and Go wire definitions with the published Rust implementation.
mod wire;

use blake2::{digest::consts::U16, Blake2b, Digest};
use mithril_stm::{
    AggregateSignature, AggregateSignatureType, AncillaryGenesisData, AncillaryProofInput, Clerk,
    Initializer, KeyRegistration, MithrilMembershipDigest, Parameters,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde_json::{json, Value};
use std::{env, fs};

type D = MithrilMembershipDigest;

fn intermediates(proof: &Value) -> Value {
    let mut keys = Vec::new();
    let mut sigs = Vec::new();
    let mut transcript = Blake2b::<U16>::new();
    for entry in proof["signatures"].as_array().unwrap() {
        let sig: Vec<u8> = serde_json::from_value(entry[0]["sigma"].clone()).unwrap();
        let key: Vec<u8> = serde_json::from_value(entry[1][0].clone()).unwrap();
        keys.push(blst::min_sig::PublicKey::from_bytes(&key).unwrap());
        transcript.update(&sig);
        sigs.push(blst::min_sig::Signature::from_bytes(&sig).unwrap());
    }
    // Rust verifies the complete proof below. Record its intermediate transcript
    // separately using the same 128-bit little-endian scalar convention.
    let coefficients: Vec<_> = if sigs.len() == 1 {
        vec![] // Rust bypasses weighting for a single signature.
    } else {
        (0..sigs.len())
            .map(|i| hex::encode(transcript.clone().chain_update(i.to_be_bytes()).finalize()))
            .collect()
    };
    use blst::MultiPoint;
    let (key, sig) = if sigs.len() == 1 {
        (keys[0], sigs[0])
    } else {
        let scalars = hex::decode(coefficients.concat()).unwrap();
        (
            keys.as_slice().mult(&scalars, 128).to_public_key(),
            sigs.as_slice().mult(&scalars, 128).to_signature(),
        )
    };
    json!({"coefficients": coefficients, "key": hex::encode(key.to_bytes()), "signature": hex::encode(sig.to_bytes())})
}

fn committee(name: &str, seed: u8, stakes: &[u64], params: Parameters) -> Vec<Value> {
    let mut rng = ChaCha20Rng::from_seed([seed; 32]);
    let mut message = [0u8; 32];
    rng.fill_bytes(&mut message);
    let mut registry = KeyRegistration::initialize();
    let mut init = Vec::new();
    for &stake in stakes {
        let i = Initializer::new(params, stake, &mut rng);
        registry
            .register(
                stake,
                &i.get_verification_key_proof_of_possession_for_concatenation(),
            )
            .unwrap();
        init.push(i);
    }
    let closed = registry.close_registration(&params).unwrap();
    let signers: Vec<_> = init
        .into_iter()
        .map(|i| i.try_create_signer::<D>(&closed).unwrap())
        .collect();
    let clerk = Clerk::new_clerk_from_signer(&signers[0]);
    let avk = clerk.compute_aggregate_verification_key();
    let signatures: Vec<_> = signers
        .iter()
        .filter_map(|s| s.create_single_signature(&message).ok())
        .collect();
    let (proof, _) = clerk
        .aggregate_signatures_with_type(
            &signatures,
            &message,
            AggregateSignatureType::Concatenation,
            AncillaryProofInput::new(None, AncillaryGenesisData::new()),
        )
        .unwrap();
    let key = avk.to_concatenation_aggregate_verification_key();
    let original = serde_json::to_value(&proof).unwrap();
    let weighted = intermediates(&original);
    if name == "ibc-two-signers" {
        assert_eq!(original["signatures"].as_array().unwrap().len(), 2);
        assert_eq!(weighted["signature"], "841e2c60eda99a90a98a82aff94bb207dea050fab0cf8b343e6ac84420c699d2a699e6f817e7da340ed7baf4c893749e");
    }
    let mut cases = Vec::new();
    let mut record = |label: &str, msg: &[u8], proof: &AggregateSignature<D>, accepted: bool| {
        let result = proof.verify(msg, &avk, &params, None, None).is_ok();
        assert_eq!(result, accepted, "{label}");
        cases.push(
            json!({"name": label, "params": params, "message": hex::encode(msg),
            "key": key, "proof": proof, "key_v1": hex::encode(key.to_bytes().unwrap()),
            "proof_v1": hex::encode(proof.to_bytes().unwrap()), "valid": result,
            "aggregation": if result { Some(&weighted) } else { None } }),
        );
    };
    record(name, &message, &proof, true);
    if name == "ibc-two-signers" {
        record("different-message", b"a different message", &proof, false);
        let mut changed = original.clone();
        let idx = changed["signatures"][0][0]["indexes"][0].clone();
        changed["signatures"][1][0]["indexes"][0] = idx;
        record(
            "repeated-index",
            &message,
            &serde_json::from_value(changed).unwrap(),
            false,
        );
        let mut changed = original.clone();
        changed["signatures"][1][0]["sigma"] = original["signatures"][0][0]["sigma"].clone();
        record(
            "different-signature",
            &message,
            &serde_json::from_value(changed).unwrap(),
            false,
        );
        // Keep the authenticated BLS points and membership path intact so the
        // rejection comes from a distinct losing draw of the final signer.
        let used: std::collections::BTreeSet<u64> = original["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|s| {
                s[0]["indexes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_u64().unwrap())
            })
            .collect();
        let mut changed = original.clone();
        let last = changed["signatures"][1][0]["indexes"]
            .as_array_mut()
            .unwrap()
            .last_mut()
            .unwrap();
        *last = json!((0..params.m).find(|i| !used.contains(i)).unwrap());
        record(
            "losing-draw",
            &message,
            &serde_json::from_value(changed).unwrap(),
            false,
        );
        let mut changed = original;
        let node = &mut changed["batch_proof"]["values"][0][0];
        *node = json!(node.as_u64().unwrap() ^ 1);
        record(
            "wrong-membership",
            &message,
            &serde_json::from_value(changed).unwrap(),
            false,
        );
    }
    cases
}

fn main() {
    let mut args = env::args_os().skip(1);
    let dst = args.next().expect("provide vector output path");
    let go = args.next();
    let mut cases = committee(
        "ibc-two-signers",
        4,
        &[(1 << 53) + 1, (1 << 53) + 3, 9_007_199_254_740_993, 12_345],
        Parameters {
            k: 40,
            m: 400,
            phi_f: 0.2,
        },
    );
    cases.extend(committee(
        "single-signer",
        7,
        &[100],
        Parameters {
            k: 2,
            m: 4,
            phi_f: 1.0,
        },
    ));
    cases.extend(committee(
        "uneven-tree",
        3,
        &[100, 110, 120, 130, 140],
        Parameters {
            k: 85,
            m: 500,
            phi_f: 0.25,
        },
    ));
    if let Some(path) = go {
        let source = wire::generate(&cases[0]);
        for case in &cases[1..] {
            assert_eq!(
                wire::generate(case),
                source,
                "inconsistent wire format for {}",
                case["name"]
            );
        }
        fs::write(path, source).unwrap();
    }
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    fs::write(dst, bytes).unwrap();
}

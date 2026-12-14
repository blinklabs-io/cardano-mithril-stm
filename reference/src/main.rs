//! Generate test vectors and Go wire definitions with the published Rust implementation.
#[cfg(feature = "snark")]
mod wire;

use blake2::{digest::consts::U16, Blake2b, Digest};
use mithril_stm::{
    AggregateSignature, AggregateSignatureType, AncillaryGenesisData, AncillaryProofInput, Clerk,
    Initializer, KeyRegistration, MithrilMembershipDigest, Parameters,
};
#[cfg(feature = "snark")]
use mithril_stm::{AggregateVerificationKey, BaseFieldElement, SchnorrSigningKey, SingleSignature};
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

// The high-level signer uses OsRng for Schnorr. Re-sign the same root and
// message with the fixture RNG so the response and challenge are reproducible.
#[cfg(feature = "snark")]
fn seed_schnorr(
    signature: &SingleSignature,
    key: &SchnorrSigningKey,
    avk: &AggregateVerificationKey<D>,
    message: &[u8; 32],
    rng: &mut ChaCha20Rng,
) -> SingleSignature {
    let slot = avk
        .to_snark_aggregate_verification_key()
        .unwrap()
        .to_rigid_slot_bytes()
        .unwrap();
    let input = [
        BaseFieldElement::from_raw(slot[..32].try_into().unwrap()).unwrap(),
        BaseFieldElement::from_message_collision_resistant(message),
    ];
    let seeded = serde_json::to_value(key.sign_unique(&input, rng).unwrap()).unwrap();
    let mut value = serde_json::to_value(signature).unwrap();
    let original = &mut value["snark_signature"]["schnorr_signature"];
    assert_eq!(original["commitment_point"], seeded["commitment_point"]);
    *original = seeded;
    serde_json::from_value(value).unwrap()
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
                #[cfg(feature = "snark")]
                i.get_verification_key_for_snark(),
            )
            .unwrap();
        init.push(i);
    }
    let closed = registry.close_registration(&params).unwrap();
    #[cfg(feature = "snark")]
    let signing_key = init[0].schnorr_signing_key.clone().unwrap();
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
    #[cfg(feature = "snark")]
    let signatures = {
        assert_eq!(signers.len(), 1);
        let signer = &signers[0];
        let signature = seed_schnorr(&signatures[0], &signing_key, &avk, &message, &mut rng);
        signature
            .verify(
                &params,
                &signer.get_bls_verification_key(),
                &signer.get_stake(),
                &avk,
                &message,
                signer.get_schnorr_verification_key(),
            )
            .unwrap();
        [signature]
    };
    #[cfg(not(feature = "snark"))]
    let ancillary = AncillaryProofInput::new(None, AncillaryGenesisData::new());
    #[cfg(feature = "snark")]
    let ancillary = AncillaryProofInput::new(
        None,
        AncillaryGenesisData::new(Vec::new(), None, None),
        Vec::new(),
    );
    let (proof, _) = clerk
        .aggregate_signatures_with_type(
            &signatures,
            &message,
            AggregateSignatureType::Concatenation,
            ancillary,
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

fn single_signer(name: &str) -> Vec<Value> {
    committee(
        name,
        7,
        &[100],
        Parameters {
            k: 2,
            m: 4,
            phi_f: 1.0,
        },
    )
}

#[cfg(not(feature = "snark"))]
fn main() {
    let dst = env::args_os().nth(1).expect("provide vector output path");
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
    cases.extend(single_signer("single-signer"));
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
    write_cases(dst, &cases);
}

#[cfg(feature = "snark")]
fn main() {
    let mut args = env::args_os().skip(1);
    let src = args
        .next()
        .expect("provide vectors from the build without snark");
    let dst = args.next().expect("provide vector output path");
    let go = args.next().expect("provide Go output path");
    let mut cases: Vec<Value> = serde_json::from_slice(&fs::read(src).unwrap()).unwrap();
    let extended = single_signer("single-signer-with-snark");
    fs::write(go, wire::generate(&cases, &extended[0])).unwrap();
    cases.extend(extended);
    write_cases(dst, &cases);
}

fn write_cases(dst: std::ffi::OsString, cases: &[Value]) {
    let mut bytes = serde_json::to_vec_pretty(cases).unwrap();
    bytes.push(b'\n');
    fs::write(dst, bytes).unwrap();
}

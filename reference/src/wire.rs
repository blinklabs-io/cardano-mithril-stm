//! Derive Go's field readers from the objects serialized by mithril-stm.
use blake2::Digest;
use mithril_stm::{
    AggregateSignatureType, LotteryIndex, MembershipDigest, MithrilMembershipDigest, Stake,
};
use serde_json::{json, Value};
use std::fmt::Write;

// The CBOR envelopes are private to mithril-stm. Normalize both CBOR byte strings
// and arrays of bytes to JSON arrays so we can compare the shared objects.
fn cbor(bytes: &[u8], version: u8) -> Value {
    assert_eq!(bytes[0], version, "inconsistent CBOR version");
    let value: ciborium::Value = ciborium::from_reader(&bytes[1..]).unwrap();
    serde_json::to_value(value).unwrap()
}

fn go_field(key: &str) -> String {
    let mut parts = key.split('_');
    let mut name = parts.next().unwrap().to_owned();
    for part in parts {
        let mut chars = part.chars();
        name.push(chars.next().unwrap().to_ascii_uppercase());
        name.push_str(chars.as_str());
    }
    name
}

fn object(out: &mut String, name: &str, sample: &Value, count: usize) {
    write_object(out, name, sample, count, None);
}

fn write_object(
    out: &mut String,
    name: &str,
    sample: &Value,
    count: usize,
    optional: Option<&str>,
) {
    let mut keys: Vec<_> = sample.as_object().expect(name).keys().collect();
    keys.sort_unstable();
    // A new field needs a decision about how to validate it before Go accepts it.
    assert_eq!(keys.len(), count, "unexpected {name} fields: {keys:?}");
    let mut fields = Vec::new();
    let mut names = Vec::new();
    let mut values = Vec::new();
    for key in keys {
        fields.push(go_field(key));
        names.push(format!("{key:?}"));
        values.push(format!("m[{key:?}]"));
    }
    let reader = if let Some(key) = optional {
        fields.push(go_field(key));
        names.insert(0, format!("{key:?}"));
        values.push(format!("m[{key:?}]"));
        "objectWithOptional"
    } else {
        "object"
    };
    writeln!(
        out,
        "
type wire{name} struct {{
    {fields} any
}}

func (r *reader) read{name}(v any) wire{name} {{
    m := r.{reader}(v, {names})
    return wire{name}{{{values}}}
}}",
        fields = fields.join(", "),
        names = names.join(", "),
        values = values.join(", "),
    )
    .unwrap();
}

pub fn generate(cases: &[Value], extended: &Value) -> String {
    // Only this reviewed extension may differ between feature configurations.
    let (mut out, metadata) = definitions(extended);
    let snark = metadata.expect("expected snark_signature in the snark build");
    for case in cases {
        let (source, metadata) = definitions(case);
        assert!(
            metadata.is_none(),
            "unexpected snark_signature without snark"
        );
        assert_eq!(source, out, "inconsistent wire format for {}", case["name"]);
    }
    let schnorr = &snark["schnorr_signature"];
    let size = schnorr["commitment_point"].as_array().unwrap().len();
    assert_eq!(schnorr["response"].as_array().unwrap().len(), size);
    assert_eq!(schnorr["challenge"].as_array().unwrap().len(), size);
    writeln!(out, "\nconst schnorrComponentSize = {size}").unwrap();
    object(&mut out, "SnarkSignature", &snark, 3);
    object(&mut out, "SchnorrSignature", schnorr, 3);
    out
}

fn definitions(case: &Value) -> (String, Option<Value>) {
    let key = &case["key"];
    let proof = &case["proof"];
    let bytes = hex::decode(case["proof_v1"].as_str().unwrap()).unwrap();
    let version = bytes[0];
    let nested = |v: &Value| {
        let bytes: Vec<u8> = serde_json::from_value(v.clone()).unwrap();
        cbor(&bytes, version)
    };
    let envelope = cbor(&bytes, version);
    let proof_type = AggregateSignatureType::Concatenation.get_byte_encoding_prefix();
    assert_eq!(envelope["signature_type"], proof_type);
    let inner = nested(&envelope["proof_bytes"]);
    let signer = nested(&inner["signature_bytes"][0]);
    let mut signature = nested(&signer["signature_bytes"]);
    let party = nested(&signer["registration_entry_bytes"]);

    // The key, Merkle path and individual signature have the same fields in
    // both encodings. JSON encodes the signer and its registration as tuples.
    let key_bytes = hex::decode(case["key_v1"].as_str().unwrap()).unwrap();
    assert_eq!(cbor(&key_bytes, version), *key);
    assert_eq!(nested(&inner["batch_proof_bytes"]), proof["batch_proof"]);
    assert_eq!(
        proof["signatures"][0],
        json!([signature, [party["verification_key_bytes"], party["stake"]]])
    );

    let hash_size = <MithrilMembershipDigest as MembershipDigest>::ConcatenationHash::output_size();
    let sig_size = signature["sigma"].as_array().unwrap().len();
    let key_size = party["verification_key_bytes"].as_array().unwrap().len();
    let stake_size = Stake::default().to_be_bytes().len();
    let index_size = LotteryIndex::default().to_le_bytes().len();
    // Go writes both values with encoding/binary's uint64 methods. A change
    // in width would also change the Merkle leaves or the lottery transcript.
    assert_eq!(stake_size, 8, "Go encodes stakes as uint64");
    assert_eq!(index_size, 8, "Go encodes lottery indices as uint64");

    let mut out = format!(
        "// Code generated by make generate from mithril-stm. DO NOT EDIT.

package mithril

const (
    cborVersion = {version}
    concatenationProofType = {proof_type}
    merkleHashSize = {hash_size}
    signatureSize = {sig_size}
    verificationKeySize = {key_size}
    stakeSize = {stake_size}
    lotteryIndexSize = {index_size}
)
"
    );
    object(&mut out, "AggregateKey", key, 2);
    object(&mut out, "Commitment", &key["mt_commitment"], 3);
    object(&mut out, "JSONProof", proof, 2);
    object(&mut out, "SignatureEnvelope", &envelope, 2);
    object(&mut out, "ProofEnvelope", &inner, 2);
    object(&mut out, "BatchProof", &proof["batch_proof"], 3);
    object(&mut out, "SignerEnvelope", &signer, 2);
    object(&mut out, "Registration", &party, 2);
    let optional = "snark_signature";
    let metadata = signature.as_object_mut().unwrap().remove(optional);
    write_object(&mut out, "Signature", &signature, 3, Some(optional));
    (out, metadata)
}

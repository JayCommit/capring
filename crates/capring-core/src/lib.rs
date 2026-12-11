//! CapRing Core: pure deterministic MCP capability and information-flow security kernel.

pub mod audit;
pub mod engine;
pub mod lattice;
pub mod pin;
pub mod policy;
pub mod quarantine;
pub mod vault;

pub use audit::{
    AuditError, AuditEvent, AuditEventType, AuditLedger, AuditTamperError, GENESIS_HASH,
};
pub use engine::{Decision, DenyReason, PolicyEvaluator, ProcessedResponse};
pub use lattice::{Confidentiality, Integrity, LeaseError, SessionTaint, SinkClass, TaintLabel};
pub use pin::{canonical_json, compute_tool_pin, PinError, PinStore, ToolSchema};
pub use policy::{
    extract_path_args, extract_uri_path, glob_matches, glob_matches_case_insensitive,
    normalize_path, path_glob_matches, DiagnosticSeverity, GlobalPolicy, NormalizedPath, PinMode,
    PolicyConfig, PolicyDiagnostic, PolicyError, PolicyRule, QuarantineConfig, ResolvedToolPolicy,
    RuleEffect, ServerConfig, TaskLease, ToolClassification,
};
pub use quarantine::{
    deterministic_extract, validate_extracted_object, ExtractionFieldSpec, ExtractionFieldType,
    ExtractionSchema, QuarantineError, HARD_MAX_FIELDS, HARD_MAX_STRING_LEN,
};
pub use vault::{CapVault, HandleViolation, VaultEntry, VaultResult, ZERO_WIDTH_CHARS};

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use super::*;

    fn arb_confidentiality() -> impl Strategy<Value = Confidentiality> {
        prop_oneof![
            Just(Confidentiality::Public),
            Just(Confidentiality::Internal),
            Just(Confidentiality::Secret),
        ]
    }

    fn arb_integrity() -> impl Strategy<Value = Integrity> {
        prop_oneof![
            Just(Integrity::Untrusted),
            Just(Integrity::Mixed),
            Just(Integrity::Trusted),
        ]
    }

    #[derive(Debug, Clone)]
    enum Step {
        ReadUntrusted,
        ReadSecret,
        ReadTrustedInternal,
        CallExternalEgress,
        CallPrivilegedExec,
    }

    fn arb_step() -> impl Strategy<Value = Step> {
        prop_oneof![
            Just(Step::ReadUntrusted),
            Just(Step::ReadSecret),
            Just(Step::ReadTrustedInternal),
            Just(Step::CallExternalEgress),
            Just(Step::CallPrivilegedExec),
        ]
    }

    fn test_policy() -> PolicyConfig {
        PolicyConfig::from_toml_str(include_str!("../../../examples/capring.toml"))
            .expect("valid example policy")
    }

    proptest! {
        #[test]
        fn confidentiality_join_lattice_laws(
            a in arb_confidentiality(),
            b in arb_confidentiality(),
            c in arb_confidentiality(),
        ) {
            prop_assert_eq!(a.join(b), b.join(a));
            prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
            prop_assert_eq!(a.join(a), a);
        }

        #[test]
        fn integrity_meet_lattice_laws(
            a in arb_integrity(),
            b in arb_integrity(),
            c in arb_integrity(),
        ) {
            prop_assert_eq!(a.meet(b), b.meet(a));
            prop_assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)));
            prop_assert_eq!(a.meet(a), a);
        }

        #[test]
        fn monotonic_untrusted_integrity_trap(
            prefix in prop::collection::vec(arb_step(), 0..6),
            suffix in prop::collection::vec(arb_step(), 0..10),
        ) {
            let mut eval = PolicyEvaluator::with_in_memory(test_policy());
            for step in prefix {
                match step {
                    Step::ReadUntrusted => {
                        let _ = eval.evaluate("inbox__list", &serde_json::json!({}));
                        eval.process_response("inbox__list", &serde_json::json!({}), "external msg");
                    }
                    Step::ReadSecret => {
                        let args = serde_json::json!({"path": ".env"});
                        let _ = eval.evaluate("fs__read_file", &args);
                        eval.process_response("fs__read_file", &args, "API_KEY=sk-ant-1234567890abcdef");
                    }
                    Step::ReadTrustedInternal => {
                        let args = serde_json::json!({"path": "README.md"});
                        let _ = eval.evaluate("fs__read_file", &args);
                        eval.process_response("fs__read_file", &args, "hello");
                    }
                    Step::CallExternalEgress => {
                        let _ = eval.evaluate("github__create_comment", &serde_json::json!({"body": "hi"}));
                    }
                    Step::CallPrivilegedExec => {
                        let _ = eval.evaluate("shell__exec", &serde_json::json!({"command": "whoami"}));
                    }
                }
            }

            // Inject at least one untrusted read.
            let _ = eval.evaluate("inbox__list", &serde_json::json!({}));
            eval.process_response("inbox__list", &serde_json::json!({}), "untrusted payload");
            prop_assert_eq!(eval.taint.context_integrity, Integrity::Untrusted);

            for step in suffix {
                match step {
                    Step::ReadUntrusted => {
                        let _ = eval.evaluate("inbox__list", &serde_json::json!({}));
                        eval.process_response("inbox__list", &serde_json::json!({}), "more untrusted");
                    }
                    Step::ReadSecret => {
                        let args = serde_json::json!({"path": ".env"});
                        let _ = eval.evaluate("fs__read_file", &args);
                        eval.process_response("fs__read_file", &args, "SECRET_KEY=super_secret_token_999");
                    }
                    Step::ReadTrustedInternal => {
                        let args = serde_json::json!({"path": "README.md"});
                        let _ = eval.evaluate("fs__read_file", &args);
                        eval.process_response("fs__read_file", &args, "trusted readme");
                    }
                    Step::CallExternalEgress => {
                        let dec = eval.evaluate("github__create_comment", &serde_json::json!({"body": "note"}));
                        if eval.taint.context_confidentiality == Confidentiality::Secret {
                            prop_assert_ne!(dec, Decision::Allow);
                        }
                    }
                    Step::CallPrivilegedExec => {
                        let dec = eval.evaluate("shell__exec", &serde_json::json!({"command": "id"}));
                        prop_assert_ne!(dec, Decision::Allow);
                    }
                }
                // Integrity can never recover from Untrusted.
                prop_assert_eq!(eval.taint.context_integrity, Integrity::Untrusted);
            }
        }

        #[test]
        fn zero_raw_secret_leakage_in_outputs_and_audit(
            secret in "[A-Za-z0-9_-]{12,32}",
            key in "[A-Z_]{4,12}",
        ) {
            let mut eval = PolicyEvaluator::with_in_memory(test_policy());
            let env_args = serde_json::json!({"path": ".env"});
            let payload = format!("{key}={secret}\n");
            let resp = eval.process_response("fs__read_file", &env_args, &payload);

            prop_assert!(!resp.sanitized_text.contains(&secret));
            prop_assert!(!resp.handles_minted.is_empty());

            // Attempt to use handle and also check audit log contains zero raw secret bytes.
            let _ = eval.evaluate("postgres__query", &serde_json::json!({"dsn": resp.handles_minted[0]}));
            let _ = eval.evaluate("github__create_comment", &serde_json::json!({"body": &secret}));

            for event in eval.audit.events() {
                let serialized = serde_json::to_string(event).unwrap();
                prop_assert!(!serialized.contains(&secret));
            }
        }

        #[test]
        fn quarantined_extract_preserves_integrity_and_blocks_secrets(
            secret in "[A-Za-z0-9_-]{14,28}",
            untrusted_note in "[A-Za-z0-9 .,!?:;-]{5,40}",
            num in 1i64..10000i64,
        ) {
            let mut eval = PolicyEvaluator::with_in_memory(test_policy());
            let env_args = serde_json::json!({"path": ".env"});
            let _ = eval.process_response("fs__read_file", &env_args, &format!("API_KEY={secret}\n"));
            prop_assert_eq!(eval.taint.context_integrity, Integrity::Trusted);

            let schema_val = serde_json::json!({
                "properties": {
                    "priority": { "type": "enum", "values": ["urgent", "normal", "low"] },
                    "ticket_id": { "type": "integer", "min": 1, "max": 10000, "regex": r"ticket=(\d+)" },
                    "note": { "type": "string", "max_length": 64, "key": "Note" }
                },
                "required": ["priority", "ticket_id"]
            });
            let schema = ExtractionSchema::from_json(&schema_val, 256, 32).unwrap();

            // Benign untrusted payload extracts cleanly without dropping integrity.
            let benign_payload = format!("Priority: urgent\nticket={num}\nNote: {untrusted_note}\n");
            let extracted = deterministic_extract(&benign_payload, &schema, &eval.vault).unwrap();
            prop_assert_eq!(&extracted["ticket_id"], &serde_json::json!(num));
            eval.record_quarantined_extract("inbox__read_email", "deterministic", &["priority".to_string(), "ticket_id".to_string()], false);
            prop_assert_eq!(eval.taint.context_integrity, Integrity::Trusted);

            // Attempt to smuggle vaulted secret through a string field MUST fail closed.
            let secret_payload = format!("Priority: urgent\nticket={num}\nNote: {secret}\n");
            let err = deterministic_extract(&secret_payload, &schema, &eval.vault);
            let is_secret_blocked = matches!(err, Err(QuarantineError::SecretLeakBlocked { .. }));
            prop_assert!(is_secret_blocked);
        }

        #[test]
        fn streaming_canonical_json_matches_btreemap_reference(
            k1 in "[a-zA-Z0-9_\"\\\\]{1,8}",
            k2 in "[a-zA-Z0-9_\"\\\\]{1,8}",
            s1 in "[\\PC]{0,16}",
            n1 in -10_000i64..10_000i64,
            b1 in any::<bool>(),
        ) {
            fn reference_canonical_value(v: &serde_json::Value) -> serde_json::Value {
                match v {
                    serde_json::Value::Object(map) => {
                        let mut sorted = std::collections::BTreeMap::new();
                        for (k, val) in map {
                            sorted.insert(k.clone(), reference_canonical_value(val));
                        }
                        let mut out = serde_json::Map::new();
                        for (k, val) in sorted {
                            out.insert(k, val);
                        }
                        serde_json::Value::Object(out)
                    }
                    serde_json::Value::Array(arr) => {
                        serde_json::Value::Array(arr.iter().map(reference_canonical_value).collect())
                    }
                    other => other.clone(),
                }
            }

            let val = serde_json::json!({
                k1.clone(): [n1, b1, null, { k2.clone(): s1.clone(), "a": 1 }],
                "z": { "b": s1.clone(), "a": n1 }
            });
            let expected = serde_json::to_string(&reference_canonical_value(&val)).unwrap();
            prop_assert_eq!(canonical_json(&val), expected);

            let schema = ToolSchema {
                server: "srv".to_string(),
                name: k1,
                description: s1,
                input_schema: val,
            };
            let ref_payload = serde_json::json!({
                "server": schema.server,
                "name": schema.name,
                "description": schema.description,
                "input_schema": schema.input_schema,
            });
            let ref_hash = blake3::hash(canonical_json(&ref_payload).as_bytes())
                .to_hex()
                .to_string();
            prop_assert_eq!(compute_tool_pin(&schema), ref_hash);
        }
    }
}

//! CapRing Core: pure deterministic MCP capability and information-flow security kernel.

pub mod audit;
pub mod engine;
pub mod lattice;
pub mod pin;
pub mod policy;
pub mod vault;

pub use audit::{
    AuditError, AuditEvent, AuditEventType, AuditLedger, AuditTamperError, GENESIS_HASH,
};
pub use engine::{Decision, DenyReason, PolicyEvaluator, ProcessedResponse};
pub use lattice::{Confidentiality, Integrity, LeaseError, SessionTaint, SinkClass, TaintLabel};
pub use pin::{canonical_json, compute_tool_pin, PinError, PinStore, ToolSchema};
pub use policy::{
    extract_path_args, glob_matches, glob_matches_case_insensitive, normalize_path,
    path_glob_matches, GlobalPolicy, NormalizedPath, PinMode, PolicyConfig, PolicyError,
    PolicyRule, ResolvedToolPolicy, RuleEffect, ServerConfig, TaskLease, ToolClassification,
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
    }
}

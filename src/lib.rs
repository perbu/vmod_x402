use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use serde_json::Value;
use tokio::runtime::Runtime;
use url::Url;
use varnish::vcl::{Ctx, LogTag};
use x402_chain_eip155::chain::config::{Eip155ChainConfig, Eip155ChainConfigInner, RpcConfig};
use x402_chain_eip155::chain::types::Eip155ChainReference;
use x402_chain_eip155::chain::Eip155ChainProvider;
use x402_chain_eip155::{V1Eip155Exact, V2Eip155Exact};
use x402_types::chain::{ChainId, FromConfig};
use x402_types::config::LiteralOrEnv;
use x402_types::proto;
use x402_types::scheme::{
    SchemeHandlerSlug, X402SchemeFacilitator, X402SchemeFacilitatorBuilder, X402SchemeId,
};

/// Well-known throwaway private key (secp256k1 generator point).
/// Used only because `Eip155ChainProvider` structurally requires a signer;
/// this VMOD never sends transactions.
const DUMMY_SIGNER_HEX: &str =
    "0x0000000000000000000000000000000000000000000000000000000000000001";

/// x402 payment verification engine for Varnish.
///
/// Holds a tokio runtime and pre-built scheme handlers that verify
/// on-chain payment signatures via JSON-RPC.
#[allow(non_camel_case_types)]
pub struct manager {
    runtime: Runtime,
    handlers: HashMap<SchemeHandlerSlug, Box<dyn X402SchemeFacilitator>>,
}

#[varnish::vmod]
mod x402 {
    use super::*;

    impl manager {
        /// Create a new x402 payment verification manager.
        ///
        /// - `rpc_url`:  JSON-RPC endpoint for the target chain
        ///               (e.g. "https://sepolia.base.org").
        /// - `chain_id`: CAIP-2 identifier (e.g. "eip155:84532").
        pub fn new(
            ctx: &mut Ctx,
            rpc_url: &str,
            chain_id: &str,
        ) -> Result<Self, String> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("x402: tokio runtime: {e}"))?;

            let cid: ChainId = chain_id
                .parse()
                .map_err(|e| format!("x402: bad chain_id: {e}"))?;

            let handlers = rt
                .block_on(build_handlers(rpc_url, &cid))
                .map_err(|e| format!("x402: init: {e}"))?;

            ctx.log(
                LogTag::Debug,
                format!("x402: ready on {chain_id} ({} handlers)", handlers.len()),
            );

            Ok(Self {
                runtime: rt,
                handlers,
            })
        }

        /// Verify an x402 payment against the given requirements.
        ///
        /// - `payment_json`:      raw JSON from the `Payment-Signature` (v2)
        ///                        or `X-Payment` (v1) request header.
        /// - `requirements_json`: JSON-encoded payment requirements for this
        ///                        resource (scheme, amount, pay_to, asset, etc.).
        ///
        /// Returns `true` when the on-chain payment is cryptographically valid
        /// and satisfies the stated requirements.
        pub fn verify(
            &self,
            ctx: &mut Ctx,
            payment_json: &str,
            requirements_json: &str,
        ) -> bool {
            let request = match build_verify_request(payment_json, requirements_json) {
                Ok(r) => r,
                Err(e) => {
                    ctx.log(LogTag::Error, format!("x402: bad input: {e}"));
                    return false;
                }
            };

            let slug = match request.scheme_handler_slug() {
                Some(s) => s,
                None => {
                    ctx.log(
                        LogTag::Error,
                        "x402: cannot determine scheme from request".to_string(),
                    );
                    return false;
                }
            };

            let handler = match self.handlers.get(&slug) {
                Some(h) => h,
                None => {
                    ctx.log(LogTag::Error, format!("x402: unsupported scheme: {slug}"));
                    return false;
                }
            };

            // block_on is safe here: Varnish worker threads are plain OS threads,
            // not tokio tasks, so there is no nested-runtime conflict.
            match self.runtime.block_on(handler.verify(&request)) {
                Ok(resp) => {
                    if is_valid(&resp) {
                        true
                    } else {
                        ctx.log(
                            LogTag::Debug,
                            format!("x402: payment invalid: {}", resp.0),
                        );
                        false
                    }
                }
                Err(e) => {
                    ctx.log(LogTag::Error, format!("x402: verify error: {e}"));
                    false
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers (outside the vmod module -- plain Rust, not exported to VCL)
// ---------------------------------------------------------------------------

/// Build V1 and V2 exact-scheme handlers for the given chain.
///
/// Uses `Arc<Eip155ChainProvider>` to satisfy the `'static` bound on the
/// builder impls.  `SchemeRegistry::build()` is bypassed because its
/// `for<'a>` HRTB on `X402SchemeBlueprint` conflicts with the `'static`
/// bound on the concrete builder impls.
async fn build_handlers(
    rpc_url: &str,
    chain_id: &ChainId,
) -> Result<HashMap<SchemeHandlerSlug, Box<dyn X402SchemeFacilitator>>, String> {
    // e.g. "eip155:84532" -> 84532
    let chain_ref_num: u64 = chain_id
        .reference()
        .parse()
        .map_err(|e| format!("non-numeric chain reference: {e}"))?;
    let chain_ref = Eip155ChainReference::new(chain_ref_num);

    let rpc_url: Url = rpc_url
        .parse()
        .map_err(|e| format!("bad rpc_url: {e}"))?;

    let dummy_key = x402_chain_eip155::chain::config::EvmPrivateKey::from_str(DUMMY_SIGNER_HEX)
        .map_err(|e| format!("dummy signer: {e}"))?;

    let config = Eip155ChainConfig {
        chain_reference: chain_ref,
        inner: Eip155ChainConfigInner {
            eip1559: true,
            flashblocks: false,
            signers: vec![LiteralOrEnv::from_literal(dummy_key)],
            rpc: vec![RpcConfig {
                http: LiteralOrEnv::from_literal(rpc_url),
                rate_limit: None,
            }],
            receipt_timeout_secs: 30,
        },
    };

    let provider = Arc::new(
        Eip155ChainProvider::from_config(&config)
            .await
            .map_err(|e| format!("chain provider: {e}"))?,
    );

    // Build handlers directly, bypassing SchemeBlueprints + SchemeRegistry.
    let v1_handler =
        X402SchemeFacilitatorBuilder::build(&V1Eip155Exact, Arc::clone(&provider), None)
            .map_err(|e| format!("v1 handler: {e}"))?;

    let v2_handler = X402SchemeFacilitatorBuilder::build(&V2Eip155Exact, provider, None)
        .map_err(|e| format!("v2 handler: {e}"))?;

    let handlers = HashMap::from([
        (
            SchemeHandlerSlug::new(
                chain_id.clone(),
                V1Eip155Exact.x402_version(),
                V1Eip155Exact.scheme().to_string(),
            ),
            v1_handler,
        ),
        (
            SchemeHandlerSlug::new(
                chain_id.clone(),
                V2Eip155Exact.x402_version(),
                V2Eip155Exact.scheme().to_string(),
            ),
            v2_handler,
        ),
    ]);

    Ok(handlers)
}

/// Combine the payment payload and requirements into a proto-level
/// `VerifyRequest` (version-agnostic raw-JSON wrapper).
fn build_verify_request(
    payment_json: &str,
    requirements_json: &str,
) -> Result<proto::VerifyRequest, String> {
    let combined = build_verify_request_json(payment_json, requirements_json)?;

    let raw = serde_json::value::to_raw_value(&combined).map_err(|e| format!("serialize: {e}"))?;

    Ok(proto::VerifyRequest::from(raw))
}

/// Build the combined verify-request JSON from payment and requirements.
///
/// Extracted from `build_verify_request` so the JSON logic is testable
/// without depending on `x402_types::proto` types.
fn build_verify_request_json(
    payment_json: &str,
    requirements_json: &str,
) -> Result<Value, String> {
    let payment: Value =
        serde_json::from_str(payment_json).map_err(|e| format!("payment json: {e}"))?;
    let requirements: Value =
        serde_json::from_str(requirements_json).map_err(|e| format!("requirements json: {e}"))?;

    let x402_version = payment
        .get("x402_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(1);

    Ok(serde_json::json!({
        "x402_version": x402_version,
        "payment_payload": payment,
        "payment_requirements": requirements,
    }))
}

/// Check whether a `VerifyResponse` indicates a valid payment.
///
/// The v1/v2 wire format serializes as `{"is_valid": true/false, ...}`
/// via a custom Serialize impl (VerifyResponseWire), not serde's default
/// enum tagging.
fn is_valid(resp: &proto::VerifyResponse) -> bool {
    resp.0
        .get("is_valid")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- build_verify_request_json ------------------------------------------

    #[test]
    fn v1_version_defaults_when_absent() {
        let payment = r#"{"scheme":"exact","payload":"0xdead"}"#;
        let reqs = r#"{"network":"eip155:84532","max_amount_required":"1000000"}"#;

        let result = build_verify_request_json(payment, reqs).unwrap();

        assert_eq!(result["x402_version"], 1);
        assert_eq!(result["payment_payload"]["scheme"], "exact");
        assert_eq!(result["payment_payload"]["payload"], "0xdead");
        assert_eq!(result["payment_requirements"]["network"], "eip155:84532");
        assert_eq!(
            result["payment_requirements"]["max_amount_required"],
            "1000000"
        );
    }

    #[test]
    fn v2_version_propagated() {
        let payment = r#"{"x402_version":2,"scheme":"exact","payload":"0xbeef"}"#;
        let reqs = r#"{"network":"eip155:84532"}"#;

        let result = build_verify_request_json(payment, reqs).unwrap();

        assert_eq!(result["x402_version"], 2);
    }

    #[test]
    fn preserves_all_requirement_fields() {
        let payment = r#"{}"#;
        let reqs = r#"{
            "scheme": "exact",
            "network": "eip155:84532",
            "max_amount_required": "500000",
            "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            "pay_to": "0xRecipient",
            "max_timeout_seconds": 300,
            "resource": "/api/data",
            "description": "test access"
        }"#;

        let result = build_verify_request_json(payment, reqs).unwrap();
        let r = &result["payment_requirements"];

        assert_eq!(r["scheme"], "exact");
        assert_eq!(r["asset"], "0x036CbD53842c5426634e7929541eC2318f3dCF7e");
        assert_eq!(r["pay_to"], "0xRecipient");
        assert_eq!(r["max_timeout_seconds"], 300);
        assert_eq!(r["resource"], "/api/data");
        assert_eq!(r["description"], "test access");
    }

    #[test]
    fn rejects_invalid_payment_json() {
        let err = build_verify_request_json("not json", r#"{}"#).unwrap_err();
        assert!(err.contains("payment json"), "error was: {err}");
    }

    #[test]
    fn rejects_invalid_requirements_json() {
        let err = build_verify_request_json(r#"{}"#, "}{bad").unwrap_err();
        assert!(err.contains("requirements json"), "error was: {err}");
    }

    #[test]
    fn both_empty_objects_still_succeeds() {
        let result = build_verify_request_json(r#"{}"#, r#"{}"#).unwrap();
        assert_eq!(result["x402_version"], 1);
        assert!(result["payment_payload"].is_object());
        assert!(result["payment_requirements"].is_object());
    }

    // -- is_valid -----------------------------------------------------------

    #[test]
    fn valid_response_returns_true() {
        let resp = proto::VerifyResponse(serde_json::json!({"is_valid": true, "payer": "0xabc"}));
        assert!(is_valid(&resp));
    }

    #[test]
    fn invalid_response_returns_false() {
        let resp = proto::VerifyResponse(
            serde_json::json!({"is_valid": false, "invalid_reason": "expired"}),
        );
        assert!(!is_valid(&resp));
    }

    #[test]
    fn missing_is_valid_returns_false() {
        let resp = proto::VerifyResponse(serde_json::json!({}));
        assert!(!is_valid(&resp));
    }

    #[test]
    fn null_response_returns_false() {
        let resp = proto::VerifyResponse(Value::Null);
        assert!(!is_valid(&resp));
    }
}

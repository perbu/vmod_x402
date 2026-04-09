# vmod_x402

A Varnish VMOD that verifies [x402](https://www.x402.org/) payment signatures on EVM-compatible chains. It sits in front of your backend and gates API access behind on-chain payment verification using the `x402-rs` crate ecosystem.

Requires Varnish 9.0+ and Rust 1.88+ (edition 2024).

## How it works

1. A client sends a request with a `Payment-Signature` (v2) or `X-Payment` (v1) header containing a signed payment payload.
2. The VMOD parses the payload, combines it with the configured payment requirements, and verifies the signature on-chain via JSON-RPC.
3. If verification passes, the request proceeds to the backend. If not, Varnish returns HTTP 402 with the payment requirements.

Verification calls `block_on` from the Varnish worker thread, so each verification blocks a thread for the duration of the RPC round-trip. Plan your worker pool size accordingly.

## Building

```sh
cargo build --release
```

The output is `target/release/libvmod_x402.so` (Linux) or `libvmod_x402.dylib` (macOS). Copy it to your Varnish VMOD directory.

## VCL interface

The `#[varnish::vmod]` proc macro generates the VMOD spec from the Rust source. There is no `.vcc` file. The VCL interface is:

```
import x402;

# Constructor: takes an RPC endpoint and a CAIP-2 chain ID.
new <name> = x402.manager(<rpc_url>, <chain_id>);

# Verify a payment. Returns true if the on-chain signature is valid.
<name>.verify(<payment_json>, <requirements_json>)
```

## Example VCL

See `default.vcl` for a complete example. The short version:

```vcl
import x402;

sub vcl_init {
    new pay = x402.manager(
        "https://sepolia.base.org",
        "eip155:84532"
    );
}

sub vcl_recv {
    if (req.url ~ "^/api/" && !req.http.Payment-Signature) {
        return (synth(402, "Payment Required"));
    }
    if (req.url ~ "^/api/") {
        if (!pay.verify(req.http.Payment-Signature, req.http.X-Pay-Require)) {
            return (synth(402, "Payment Required"));
        }
    }
}
```

## Supported chains and schemes

The VMOD registers handlers for the `exact` payment scheme on EIP-155 chains (both x402 protocol v1 and v2). It is tested against Base Sepolia (`eip155:84532`) but should work with any EVM chain that has an ERC-3009 compatible USDC deployment.

## Dependencies

| Crate | Purpose |
|---|---|
| `varnish` 0.6 | VMOD bindings and proc macro |
| `x402-types` 1.4 | Protocol types, VerifyRequest/Response |
| `x402-chain-eip155` 1.4 | EVM chain provider and scheme handlers |
| `tokio` 1 | Async runtime (current-thread, for `block_on`) |
| `serde_json` 1 | JSON parsing |
| `url` 2 | URL parsing for RPC endpoint |

## Limitations

- Verification blocks a Varnish worker thread for the RPC round-trip. No async fetch integration.
- No response caching -- every request triggers an on-chain verification.
- The `Eip155ChainProvider` requires a signer key even for read-only verification. The VMOD uses a throwaway key (`0x...0001`) that never signs transactions.
- `SchemeRegistry::build()` in `x402-types` has a HRTB/`'static` conflict in its trait bounds, so handlers are built directly via `X402SchemeFacilitatorBuilder::build()` instead.

## Tests

```sh
cargo test
```

Unit tests cover the JSON request construction and response validity checking. Integration tests require a running Varnish instance with `varnishtest`.

## License

See [LICENSE.md](LICENSE.md).

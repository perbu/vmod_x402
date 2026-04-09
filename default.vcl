# default.vcl -- x402 payment gate example
#
# Protects every path under /api/.  Clients without a valid on-chain
# payment receive HTTP 402 with a JSON body describing what to pay.

vcl 4.1;

import x402;

backend default {
    .host = "127.0.0.1";
    .port = "8080";
}

# -----------------------------------------------------------------------
# Initialise the x402 manager with an RPC endpoint and chain ID.
# Base Sepolia (eip155:84532) is used here for testing.
# -----------------------------------------------------------------------
sub vcl_init {
    new pay = x402.manager(
        "https://sepolia.base.org",
        "eip155:84532"
    );
}

# -----------------------------------------------------------------------
# Payment requirements for protected resources.
# In production you would generate this per-route or fetch it from a
# backend; here it is inlined as a VCL long-string for clarity.
#
# Fields:
#   scheme   - "exact" (pay the exact amount)
#   network  - CAIP-2 chain ID
#   asset    - ERC-20 contract address (USDC on Base Sepolia shown)
#   pay_to   - your receiving address
#   max_amount_required - denominated in the token's smallest unit
#   max_timeout_seconds - how long the payment signature stays valid
# -----------------------------------------------------------------------
sub vcl_recv {
    if (req.url ~ "^/api/") {

        # --- 1. Reject requests with no payment header at all -----------
        if (!req.http.Payment-Signature && !req.http.X-Payment) {
            return (synth(402, "Payment Required"));
        }

        # Pick whichever header the client sent (v2 preferred).
        if (req.http.Payment-Signature) {
            set req.http.X-Pay-Input = req.http.Payment-Signature;
        } else {
            set req.http.X-Pay-Input = req.http.X-Payment;
        }

        # --- 2. Define what the client must pay -------------------------
        set req.http.X-Pay-Require = {"
            {
                "scheme":               "exact",
                "network":              "eip155:84532",
                "max_amount_required":  "1000000",
                "asset":                "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                "pay_to":               "0xYOUR_RECEIVING_ADDRESS",
                "max_timeout_seconds":  300,
                "resource":             "/api/protected",
                "description":          "API access (Base Sepolia USDC)"
            }
        "};

        # --- 3. Verify the payment on-chain ----------------------------
        if (!pay.verify(req.http.X-Pay-Input, req.http.X-Pay-Require)) {
            return (synth(402, "Payment Required"));
        }

        # Payment valid -- strip internal headers before forwarding.
        unset req.http.X-Pay-Input;
        unset req.http.X-Pay-Require;
    }
}

# -----------------------------------------------------------------------
# Return a 402 response with the payment requirements.
#
# The body is a JSON PaymentRequired object that x402-aware clients
# parse to construct a payment automatically.
#
# For the base64-encoded Payment-Required header, either:
#   - pre-compute the value and paste it here, or
#   - use vmod_blob to base64-encode at runtime.
# -----------------------------------------------------------------------
sub vcl_synth {
    if (resp.status == 402) {
        set resp.http.Content-Type = "application/json";

        # Base64 of the requirements JSON (pre-computed).
        # Decode to get the same object shown in the body below.
        set resp.http.Payment-Required = "eyJ4NDAyX3ZlcnNpb24iOjEsImVycm9yIjoiUGF5bWVudCBSZXF1aXJlZCIsImFjY2VwdHMiOlt7InNjaGVtZSI6ImV4YWN0IiwibmV0d29yayI6ImVpcDE1NTo4NDUzMiIsIm1heF9hbW91bnRfcmVxdWlyZWQiOiIxMDAwMDAwIiwiYXNzZXQiOiIweDAzNkNiRDUzODQyYzU0MjY2MzRlNzkyOTU0MWVDMjMxOGYzZENGN2UiLCJwYXlfdG8iOiIweFl... (truncated for readability)";

        synthetic({"
{
    "x402_version": 1,
    "error": "Payment Required",
    "accepts": [
        {
            "scheme":               "exact",
            "network":              "eip155:84532",
            "max_amount_required":  "1000000",
            "asset":                "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
            "pay_to":               "0xYOUR_RECEIVING_ADDRESS",
            "max_timeout_seconds":  300,
            "resource":             "/api/protected",
            "description":          "API access (Base Sepolia USDC)"
        }
    ]
}
        "});
        return (deliver);
    }
}

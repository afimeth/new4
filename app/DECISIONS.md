# New4U.OS decisions

## DECIDED product thesis

- Target: 1 PC + 1 personal phone. The PC runs execution in a VM when the hardware supports it, otherwise llama.cpp/Ollama local support.
- The installer scans the system with the user's permission and under their supervision, then provisions the needed tools, SDKs, apps and models.
- Pro: a templated cloud VM (probably Fedora, session + VNC).
- Signup asks which features the user wants or doesn't; the answers produce a personal lab + execution environment that keeps being updated.
- Users can add more nodes; the network map is like a tailnet. Remote access is private, set up on the user's own host. Never expose public SSH.
- Target user: regular non-IT people who know neither SSH, MCP, RAG nor context management. Everything comes packaged and ready: WSL/Hyper-V/KVM, terminal, models.
- No servers or services to maintain for the vendor. The design must be "durable crystal" from the start. Vendor-neutral Personal AI Environment + OS.

## PROPOSED

- Product brief 012 defines the local-first product and typed Rust/Realmdoor architecture. The web/PWA and GPUI are interchangeable clients of the runtime.
- Topology brief 014 refines the tier proposal. V0 requires working T0, one verified T1 backend, and real PC–phone paired approval. T2 is a separate V1/Pro gate. Fedora, remote display software, provider, location, and pricing remain candidate choices.
- Topology brief 014 defines the consented installer, versioned feature profile, environment manifest, local-model readiness states, and the phone's separate principal. The manifest uses a content-addressed SHA-256 **digest only**. The `signed` claim is reserved for a future design with signing keys, signer identity, signature verification, and tamper tests.

## PROPOSED / TESTED

The Node CLI exercises a bounded local read, artifact hashing, feature denial, and receipt replay. The [V0 matrix](PLAN.md#v0-acceptance-matrix) tracks full product acceptance separately.

package signing

// Reserved signing domains, purposes and roles shared by Go, Rust and
// TypeScript. KnirvNetwork controller §3.4 is the canonical table; keep these
// values in sync with core/src/signing.rs and npm-package/src/signing.ts.
const (
	// ScenesDomain signs 3D scene manifests authored by a scene signer.
	ScenesDomain = "knirv.scenes"
	// PurposeSceneManifest is the sole purpose under ScenesDomain.
	PurposeSceneManifest = "scene-manifest"
	// RoleSceneSigner is the registered service role that may sign scenes.
	RoleSceneSigner = "scene-signer"
)

// CortexDomain is reserved for the KNIRV CORTEX command-center signing domain.
// Constants-only entry; purposes are gated separately from the registry.
const (
	CortexDomain = "knirv.cortex"
)

// U12 reserved chain and oracle domains. Mirrors core/src/signing.rs
// (CHAIN_DOMAIN, ORACLE_DOMAIN and their purposes).
const (
	// ChainDomain signs KNIRVCHAIN checkpoints, service messages and block proposals.
	ChainDomain = "knirv.chain"
	// PurposeChainCheckpoint is the checkpoint purpose under ChainDomain.
	PurposeChainCheckpoint = "chain-checkpoint"
	// PurposeServiceMessage is the service-to-service purpose under ChainDomain.
	PurposeServiceMessage = "service-message"
	// PurposeBlockProposer is the block-proposer purpose under ChainDomain.
	PurposeBlockProposer = "block-proposer"
	// PurposeChainRegistration is the bond-enrollment purpose under ChainDomain.
	PurposeChainRegistration = "chain-registration"
	// OracleDomain authorises NRN mints signed by the oracle.
	OracleDomain = "knirv.oracle"
	// PurposeOracleMint is the mint-authorisation purpose under OracleDomain.
	PurposeOracleMint = "oracle-mint"
	// PurposeOracleTransfer, PurposeOracleBurn, PurposeWalletRegistration and
	// PurposeVerifierAttestation are the live purposes under OracleDomain.
	PurposeOracleTransfer      = "oracle-transfer"
	PurposeOracleBurn          = "oracle-burn"
	PurposeWalletRegistration  = "wallet-registration"
	PurposeVerifierAttestation = "verifier-attestation"
)

// knirv.dve DVE signing domain and its six purposes (D6A-1; DVE_Connection.md
// D6a step 1). Mirrors core/src/signing.rs (DVE_DOMAIN and PURPOSE_DVE_*) and
// npm-package/src/signing.ts.
const (
	// DveDomain signs DVE evidence, validation, error-commit, capsule, visit and lease records.
	DveDomain = "knirv.dve"
	// PurposeDveEvidenceBundle signs a session evidence bundle.
	PurposeDveEvidenceBundle = "evidence-bundle"
	// PurposeDveValidationResult signs a node-tier validation_result event.
	PurposeDveValidationResult = "validation-result"
	// PurposeDveErrorCommit signs an ErrorNode commit accepted by KNIRVGRAPH.
	PurposeDveErrorCommit = "error-commit"
	// PurposeDveCapsule signs a content-addressed capsule manifest (B-track).
	PurposeDveCapsule = "capsule"
	// PurposeDveVisitCredential signs a roaming agent's visit scope for one lease (B-track).
	PurposeDveVisitCredential = "visit-credential"
	// PurposeDveLeaseEvent signs a lease claim, extension or expiry event (B-track).
	PurposeDveLeaseEvent = "lease-event"
	// PurposeDveSessionPair signs a DVE session pairing request from a scanning device (D6A-1b, Q462).
	PurposeDveSessionPair = "session-pair"
)

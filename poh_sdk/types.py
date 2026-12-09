from __future__ import annotations
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


# ── Scan ──────────────────────────────────────────────────────────────────────

@dataclass
class ScanOptions:
    chain_ids: Optional[List[str]] = None
    tx_hash:   Optional[str]       = None

    def to_dict(self) -> dict:
        d = {}
        if self.chain_ids is not None:
            d["chainIds"] = self.chain_ids
        if self.tx_hash is not None:
            d["txHash"] = self.tx_hash
        return d


@dataclass
class OfacMatch:
    """Present in ScanResult.ofac when the address is on the OFAC SDN list."""
    name:            str
    program:         str
    chain_code:      str
    type:            str   # "direct" | "counterparty"
    matched_address: str

    @classmethod
    def from_dict(cls, d: dict) -> "OfacMatch":
        return cls(
            name            = d.get("name", ""),
            program         = d.get("program", ""),
            chain_code      = d.get("chainCode", ""),
            type            = d.get("type", "direct"),
            matched_address = d.get("matchedAddress", ""),
        )


@dataclass
class ScanResult:
    result:          Optional[bool]
    brain_key:       Optional[str]       = None
    free_scans_left: Optional[int]       = None
    source:          Optional[str]       = None
    count:           Optional[int]       = None
    ofac:            Optional[OfacMatch] = None  # set if address is OFAC-sanctioned

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResult":
        ofac_raw = d.get("ofac")
        return cls(
            result          = d.get("result"),
            brain_key       = d.get("brainKey"),
            free_scans_left = d.get("freeScansLeft"),
            source          = d.get("source"),
            count           = d.get("count"),
            ofac            = OfacMatch.from_dict(ofac_raw) if ofac_raw and ofac_raw.get("sanctioned") else None,
        )


@dataclass
class BulkScanResult:
    job_id:          str
    status:          str
    total:           int
    poll_url:        str
    free_scans_left: Optional[int] = None

    @classmethod
    def from_dict(cls, d: dict) -> "BulkScanResult":
        return cls(
            job_id          = d["jobId"],
            status          = d["status"],
            total           = d["total"],
            poll_url        = d["pollUrl"],
            free_scans_left = d.get("freeScansLeft"),
        )


# ── Jobs ──────────────────────────────────────────────────────────────────────

@dataclass
class ScanResultItem:
    input:  str
    result: Optional[bool]
    error:  Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "ScanResultItem":
        return cls(input=d["input"], result=d.get("result"), error=d.get("error"))


@dataclass
class JobStatus:
    job_id:       str
    status:       str
    total:        int
    done:         int
    percent:      float
    results:      List[ScanResultItem]
    errors:       List[str]
    created_at:   str
    completed_at: Optional[str] = None

    @property
    def is_terminal(self) -> bool:
        return self.status in ("done", "error")

    @classmethod
    def from_dict(cls, d: dict) -> "JobStatus":
        return cls(
            job_id       = d["jobId"],
            status       = d["status"],
            total        = d["total"],
            done         = d["done"],
            percent      = d["percent"],
            results      = [ScanResultItem.from_dict(r) for r in d.get("results", [])],
            errors       = d.get("errors", []),
            created_at   = d["createdAt"],
            completed_at = d.get("completedAt"),
        )


# ── Poll options ──────────────────────────────────────────────────────────────

@dataclass
class PollOptions:
    interval:    float                              = 1.5
    """Seconds between status checks."""
    timeout:     float                              = 120.0
    """Maximum total wait time in seconds."""
    on_progress: Optional[Callable[[JobStatus], None]] = field(default=None, repr=False)


# ── Brain poll options ────────────────────────────────────────────────────────

@dataclass
class BrainPollOptions:
    interval: float = 1.5
    """Seconds between brain verdict checks."""
    timeout: float = 30.0
    """Maximum total wait time in seconds."""


# ── Scan + verdict combined ───────────────────────────────────────────────────

@dataclass
class ScanWithVerdict:
    """Combined result of :meth:`DAIClient.scan_and_verdict`."""
    scan: "ScanResult"
    verdict: "BrainVerdict"


# ── Brain verdict ──────────────────────────────────────────────────────────────

@dataclass
class BrainVerdict:
    status:     str
    verdict:    Optional[str]              = None  # "HUMAN" | "AI" | "UNCERTAIN"
    confidence: Optional[float]            = None
    signals:    Optional[Dict[str, float]] = None
    reasoning:  Optional[str]              = None

    @classmethod
    def from_dict(cls, d: dict) -> "BrainVerdict":
        return cls(
            status     = d["status"],
            verdict    = d.get("verdict"),
            confidence = d.get("confidence"),
            signals    = d.get("signals"),
            reasoning  = d.get("reasoning"),
        )


# ── Methods ───────────────────────────────────────────────────────────────────

@dataclass
class Method:
    id:          str
    type:        str
    description: str
    score:       float
    address:     Optional[str] = None
    method:      Optional[str] = None
    vote_count:  Optional[int] = None
    chain_id:    Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "Method":
        return cls(
            id          = d["id"],
            type        = d["type"],
            description = d["description"],
            score       = d["score"],
            address     = d.get("address"),
            method      = d.get("method"),
            vote_count  = d.get("voteCount"),
            chain_id    = d.get("chainId"),
        )


# ── Natural language jobs ─────────────────────────────────────────────────────

@dataclass
class AskOptions:
    """Options for submitting a natural language job to the network."""
    budget:         float        = 0.0
    """Budget in DAI units (e.g. 0.5 = 0.5 DAI). Required for skill jobs."""
    wallet_address: Optional[str] = None
    """Wallet address to charge the budget from. Required when budget > 0."""
    private_key_pem: Optional[str] = None
    """PKCS8 PEM Ed25519 private key used to sign the fee payment. Required when
    budget > 0 — skill jobs always require a fee, and the node rejects the job
    outright without a valid signed payment proof."""
    currency: Optional[str] = None
    """Fee currency ticker (aiGEL, aiKGS, …). None = DAI. `budget` is denominated
    in this currency's display units; the miner receives exactly this currency."""


@dataclass
class ChatAttachment:
    """One file attachment for chat/compute (≤1 MB on the miner).

    Prefer ``data_url`` for images and ``content`` for text.
    """
    name: str
    mime: Optional[str] = None
    content: Optional[str] = None
    content_base64: Optional[str] = None
    data_url: Optional[str] = None

    def to_dict(self) -> dict:
        d: dict = {"name": self.name}
        if self.mime:
            d["mime"] = self.mime
        if self.content is not None:
            d["content"] = self.content
        if self.content_base64 is not None:
            d["contentBase64"] = self.content_base64
        if self.data_url is not None:
            d["dataUrl"] = self.data_url
        return d


MAX_ATTACHMENT_BYTES = 1 * 1024 * 1024


@dataclass
class ComputeOptions:
    """Options for submitting a paid compute job (user-specified model + dataset)."""
    model: str
    """Which model to run, e.g. 'qwen3-1.7b', 'qwen3vl-2b'."""
    budget: float
    """Fee in DAI (e.g. 0.5 = 0.5 DAI). Required — compute jobs are never free."""
    wallet_address: str
    """Wallet address paying the fee."""
    private_key_pem: str
    """PKCS8 PEM Ed25519 private key used to sign the fee payment."""
    dataset: Optional[str] = None
    """Optional Hugging Face dataset id to ground the answer in (must be installed on the node)."""
    job_id: Optional[str] = None
    """Optional explicit job id. Auto-generated if omitted."""
    currency: Optional[str] = None
    """Fee currency ticker (aiGEL, aiKGS, …). None = DAI. `budget` is denominated
    in this currency's display units; the miner receives exactly this currency."""
    history: Optional[List[dict]] = None
    """Prior conversation turns ``[{role, content}, ...]``."""
    attachments: Optional[List[ChatAttachment]] = None
    """File attachments (text + images, ≤1 MB each)."""
    route: Optional[bool] = None
    """When False, skip skill/task-cascade auto-routing on the miner."""
    exec: Optional[dict] = None
    """Exec runner spec (``lang``, ``entry``, ``imageDigest``). The node runs
    it outside the JavaScript skill sandbox. Omitted for ordinary model jobs."""
    max_output_tokens: Optional[int] = None
    """Output tokens to reserve. A positive integer up to 4096. Omitted, generation stops at 512."""
    context_tokens: Optional[int] = None
    """Rejected when larger than the loaded per-slot context."""
    program_id: Optional[str] = None
    """Stored program id. The node appends it to the prompt so the cascade starts with program-launch."""


@dataclass
class ChatOptions:
    """Options for free-form chat (POST /chat/ask)."""
    history: Optional[List[dict]] = None
    model: Optional[str] = None
    private: bool = True
    attachments: Optional[List[ChatAttachment]] = None
    dataset_id: Optional[str] = None
    """Force a dataset after approving a 412 HF_DATASET_DOWNLOAD_REQUIRED."""
    requester_address: Optional[str] = None


# ── Fee estimation ────────────────────────────────────────────────────────────

@dataclass
class TokenRange:
    """Inclusive token bounds. ``min == max`` when the size is measured exactly."""
    min: int
    max: int

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "TokenRange":
        d = d or {}
        return cls(min=int(d.get("min", 0)), max=int(d.get("max", 0)))


@dataclass
class EstimateOptions:
    """What to estimate — the same fields a job or chat request carries.

    Pass the prompt to :meth:`DAIClient.estimate`; everything else is optional.
    """
    type: Optional[str] = None
    """``"compute"`` (default, a paid job), ``"chat"`` (OpenAI-style ``messages``) or ``"skill"``."""
    messages: Optional[List[dict]] = None
    """OpenAI-style messages for ``type="chat"`` (use this OR ``prompt``)."""
    history: Optional[List[dict]] = None
    attachments: Optional[List[ChatAttachment]] = None
    """Text is inlined and measured; images are not billed by the node."""
    skill_id: Optional[str] = None
    mcp: Optional[List[str]] = None
    """MCP tool names (``server__tool``) to run in a cascade."""
    dataset: Optional[str] = None
    """An installed Hugging Face dataset id — the rows the job would inject are measured."""
    currency: Optional[str] = None
    """Fee currency ticker; omit for DAI. Non-DAI fees are quoted off the live P2P book."""
    max_output_tokens: Optional[int] = None
    """A positive integer up to 4096. Omitted, generation stops at 512."""
    context_tokens: Optional[int] = None
    program_id: Optional[str] = None
    route: bool = True
    """``False`` skips skill/cascade routing, as on a job."""
    model: Optional[str] = None
    requester_address: Optional[str] = None
    """Defaults to the client's ``wallet_address``."""
    address: Optional[str] = None
    """The ``/job`` payload address, if any (it sets the job fee floor)."""

    def to_dict(self, prompt: Optional[str] = None) -> dict:
        d: dict = {}
        if prompt:
            d["prompt"] = prompt
        if self.type:
            d["type"] = self.type
        if self.messages:
            d["messages"] = self.messages
        if self.history:
            d["history"] = self.history
        if self.attachments:
            d["attachments"] = [a.to_dict() if hasattr(a, "to_dict") else a for a in self.attachments]
        if self.skill_id:
            d["skillId"] = self.skill_id
        if self.mcp:
            d["mcp"] = self.mcp
        if self.dataset:
            d["dataset"] = self.dataset
        if self.currency:
            d["currency"] = self.currency
        if self.max_output_tokens is not None:
            d["maxOutputTokens"] = self.max_output_tokens
        if self.context_tokens is not None:
            d["contextTokens"] = self.context_tokens
        if self.program_id:
            d["programId"] = self.program_id
        if not self.route:
            d["route"] = False
        if self.model:
            d["model"] = self.model
        if self.requester_address:
            d["requesterAddress"] = self.requester_address
        if self.address:
            d["address"] = self.address
        return d


@dataclass
class EstimateBreakdownItem:
    """One contributor to the prompt, tagged by how well its size is known."""
    id: str
    kind: str
    tokens: TokenRange
    basis: str
    """``measured`` (counted exactly), ``bounded`` (capped by the executing code) or ``assumed``."""
    ref: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "EstimateBreakdownItem":
        return cls(
            id=d.get("id", ""), kind=d.get("kind", ""), tokens=TokenRange.from_dict(d.get("tokens")),
            basis=d.get("basis", ""), ref=d.get("ref"), note=d.get("note"),
        )


@dataclass
class EstimateCall:
    """One model call the pipeline makes."""
    purpose: str
    prompt_tokens: TokenRange
    output_tokens: TokenRange
    basis: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "EstimateCall":
        return cls(
            purpose=d.get("purpose", ""), prompt_tokens=TokenRange.from_dict(d.get("promptTokens")),
            output_tokens=TokenRange.from_dict(d.get("outputTokens")), basis=d.get("basis"), note=d.get("note"),
        )


@dataclass
class FeeQuote:
    """A fee in one currency. ``raw`` is ``None`` when ``unavailable`` (nothing quotes that pair)."""
    tokens: int
    currency: str
    raw: Optional[int] = None
    """Raw units of ``currency`` (μDAI for DAI)."""
    gate: Optional[str] = None
    """The endpoint whose floor this is (set on ``minimum``)."""
    gas_price: Optional[float] = None
    source: Optional[str] = None
    via: Optional[str] = None
    display: Optional[float] = None
    unavailable: bool = False
    message: Optional[str] = None

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "FeeQuote":
        d = d or {}
        return cls(
            tokens=int(d.get("tokens", 0)), currency=d.get("currency", ""), raw=d.get("raw"),
            gate=d.get("gate"), gas_price=d.get("gasPrice"), source=d.get("source"), via=d.get("via"),
            display=d.get("display"), unavailable=bool(d.get("unavailable")), message=d.get("message"),
        )


@dataclass
class EstimateFees:
    currency: str
    minimum: FeeQuote
    """The lowest fee the node accepts — bids below it are rejected."""
    recommended: FeeQuote
    """Covers the pipeline's worst case (never below ``minimum``). Escrow this."""
    dai_minimum: Optional[FeeQuote] = None
    dai_recommended: Optional[FeeQuote] = None
    """DAI figures, present when ``currency`` is not DAI."""


@dataclass
class EstimateResult:
    """Reply from :meth:`DAIClient.estimate` (``POST /api/estimate``)."""
    type: str
    target: str
    """``"job"`` (POST /job) or ``"chat"`` (/v1, /openai/v1) — decides which minimum applies."""
    model: str
    currency: str
    gas_price: float
    route: dict
    """``{mode, predicted, reason, skillId?, tasks?}`` — ``predicted`` means it came from the deterministic router."""
    prompt_tokens: TokenRange
    output_tokens: TokenRange
    skill_compute_tokens: TokenRange
    total_tokens: TokenRange
    calls: List[EstimateCall]
    breakdown: List[EstimateBreakdownItem]
    fees: EstimateFees
    output_cap: dict
    warnings: List[str]
    raw: Optional[dict] = None

    @classmethod
    def from_dict(cls, d: dict) -> "EstimateResult":
        tokens = d.get("tokens") or {}
        f = d.get("fees") or {}
        dai = f.get("dai") or {}
        return cls(
            type=d.get("type", ""), target=d.get("target", ""), model=d.get("model", ""),
            currency=d.get("currency", "DAI"), gas_price=d.get("gasPrice", 0), route=d.get("route") or {},
            prompt_tokens=TokenRange.from_dict(tokens.get("prompt")),
            output_tokens=TokenRange.from_dict(tokens.get("output")),
            skill_compute_tokens=TokenRange.from_dict(tokens.get("skillCompute")),
            total_tokens=TokenRange.from_dict(tokens.get("total")),
            calls=[EstimateCall.from_dict(c) for c in d.get("calls") or []],
            breakdown=[EstimateBreakdownItem.from_dict(b) for b in d.get("breakdown") or []],
            fees=EstimateFees(
                currency=f.get("currency", d.get("currency", "DAI")),
                minimum=FeeQuote.from_dict(f.get("minimum")),
                recommended=FeeQuote.from_dict(f.get("recommended")),
                dai_minimum=FeeQuote.from_dict(dai["minimum"]) if dai.get("minimum") else None,
                dai_recommended=FeeQuote.from_dict(dai["recommended"]) if dai.get("recommended") else None,
            ),
            output_cap=d.get("outputCap") or {}, warnings=list(d.get("warnings") or []), raw=d,
        )


@dataclass
class ChatResult:
    """Reply from :meth:`DAIClient.chat`."""
    message: str
    type: Optional[str] = None
    skill: Optional[str] = None
    skill_id: Optional[str] = None
    cascade: bool = False
    tasks: bool = False
    jobs: Optional[list] = None
    dataset: Optional[str] = None
    dataset_id: Optional[str] = None
    from_peer: bool = False
    from_provider: Optional[str] = None
    from_chain_history: bool = False
    error: Optional[str] = None
    code: Optional[str] = None
    description: Optional[str] = None
    estimated_size_bytes: Optional[int] = None
    install_instructions: Optional[str] = None
    raw: Optional[dict] = None

    @classmethod
    def from_dict(cls, d: dict) -> "ChatResult":
        return cls(
            message=d.get("message") or d.get("reply") or "",
            type=d.get("type"),
            skill=d.get("skill"),
            skill_id=d.get("skillId"),
            cascade=bool(d.get("cascade")),
            tasks=bool(d.get("tasks")),
            jobs=d.get("jobs"),
            dataset=d.get("dataset"),
            dataset_id=d.get("datasetId"),
            from_peer=bool(d.get("_fromPeer")),
            from_provider=d.get("_fromProvider"),
            from_chain_history=bool(d.get("fromChainHistory")),
            error=d.get("error"),
            code=d.get("code"),
            description=d.get("description"),
            estimated_size_bytes=d.get("estimatedSizeBytes"),
            install_instructions=d.get("installInstructions"),
            raw=d,
        )


@dataclass
class AskJobRef:
    """Reference returned immediately after submitting a job."""
    job_id:     str
    status:     str
    status_url: Optional[str] = None
    result_url: Optional[str] = None
    message:    Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "AskJobRef":
        return cls(
            job_id     = d["jobId"],
            status     = d["status"],
            status_url = d.get("statusUrl"),
            result_url = d.get("resultUrl"),
            message    = d.get("message"),
        )


@dataclass
class AskJobStatus:
    """Lightweight status snapshot for a natural language job."""
    job_id:     str
    status:     str   # "queued" | "computing" | "done" | "error"
    error:      Optional[str] = None
    updated_at: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "AskJobStatus":
        return cls(
            job_id     = d["jobId"],
            status     = d["status"],
            error      = d.get("error"),
            updated_at = d.get("updatedAt"),
        )


@dataclass
class AskJobResult:
    """Final result returned after a natural language job completes."""
    job_id:      str
    status:      str   # "done" | "error"
    output:      Optional[object] = None
    """Raw skill output. Shape depends on the skill (e.g. read_paragraph returns author + posts + analysis)."""
    nl_response: Optional[str]    = None
    """Natural language answer generated by the miner's LLM. Present when the job included a question."""
    skill_id:    Optional[str]    = None
    tokens_used: Optional[int]    = None
    encrypted:   bool             = False
    """True when the reply is sealed in reply_cipher and output is empty."""
    reply_cipher: Optional[dict] = None
    """profile.replyCipher. Open with the requester X25519 key; output stays None until then."""
    error:       Optional[str]    = None

    @classmethod
    def from_dict(cls, d: dict) -> "AskJobResult":
        profile = d.get("profile") or {}
        # skill jobs → skillOutput; compute jobs → computeOutput.
        # Public jobs seal the reply: computeOutput is null, replyCipher is set.
        output = profile.get("skillOutput")
        if output is None:
            output = profile.get("computeOutput")
        nl = profile.get("nlResponse")
        if nl is None and isinstance(profile.get("computeOutput"), str):
            nl = profile.get("computeOutput")
        cipher = profile.get("replyCipher")
        return cls(
            job_id       = d.get("jobId", ""),
            status       = d.get("status", "done" if not d.get("error") else "error"),
            output       = output,
            nl_response  = nl,
            skill_id     = profile.get("skillId"),
            tokens_used  = profile.get("tokensUsed"),
            encrypted    = bool(cipher) and output is None or bool(profile.get("encrypted")),
            reply_cipher = cipher if isinstance(cipher, dict) else None,
            error        = d.get("error"),
        )


# ── Node info ─────────────────────────────────────────────────────────────────

@dataclass
class NodeInfo:
    """Metadata about a DAI miner node."""
    status:     str
    node_id:    Optional[str]   = None
    version:    Optional[str]   = None
    wallet:     Optional[str]   = None
    reputation: Optional[float] = None
    uptime:     Optional[int]   = None
    peers:      Optional[int]   = None

    @classmethod
    def from_dict(cls, d: dict) -> "NodeInfo":
        return cls(
            status     = d.get("status", "ok"),
            node_id    = d.get("nodeId"),
            version    = d.get("version"),
            wallet     = d.get("wallet"),
            reputation = d.get("reputation"),
            uptime     = d.get("uptime"),
            peers      = d.get("peers"),
        )


# ── Skills ────────────────────────────────────────────────────────────────────

@dataclass
class Skill:
    """A skill available on the network."""
    id:          str
    version:     Optional[str]       = None
    description: Optional[str]       = None
    triggers:    Optional[List[str]] = None
    fee_min:     Optional[int]       = None

    @classmethod
    def from_dict(cls, d: dict) -> "Skill":
        return cls(
            id          = d["id"],
            version     = d.get("version"),
            description = d.get("description"),
            triggers    = d.get("triggers"),
            fee_min     = d.get("feeMin"),
        )


# ── Wallet / blockchain ───────────────────────────────────────────────────────

@dataclass
class WalletBalance:
    address: str
    balance: int  # μDAI (1 DAI = 1e9)


@dataclass
class AccountNonce:
    address: str
    nonce: int
    pending_nonce: Optional[int] = None


@dataclass
class TxHistoryEntry:
    height: int
    delta: int
    tx_hash: str
    ts: int
    label: str


@dataclass
class TxHistoryResult:
    address: str
    entries: List[TxHistoryEntry]


@dataclass
class TxSubmitResult:
    ok: bool
    tx_hash: str
    queue_size: int

    @classmethod
    def from_dict(cls, d: dict) -> "TxSubmitResult":
        return cls(
            ok         = d.get("ok", False),
            tx_hash    = d.get("txHash", ""),
            queue_size = d.get("queueSize", 0),
        )


@dataclass
class PendingTxResult:
    txs: List[dict]
    count: int

    @classmethod
    def from_dict(cls, d: dict) -> "PendingTxResult":
        return cls(txs=d.get("txs", []), count=d.get("count", 0))


@dataclass
class MinerInfo:
    miner_address: str
    gas_price: int
    model: str
    queue_length: int
    reputation: float

    @classmethod
    def from_dict(cls, d: dict) -> "MinerInfo":
        return cls(
            miner_address = d.get("minerAddress", ""),
            gas_price     = d.get("gasPrice", 0),
            model         = d.get("model", ""),
            queue_length  = d.get("queueLength", 0),
            reputation    = d.get("reputation", 0.0),
        )


@dataclass
class KeyPair:
    signing_private_key: str  # PKCS8 PEM
    signing_public_key: str   # SPKI PEM
    address: str              # dai… address derived from signing_public_key

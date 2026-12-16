from __future__ import annotations

from typing import Literal, TypedDict

PlanTier = Literal["free", "paid", "team", "org"]
TunnelProtocol = Literal["acp", "a2a"]
TunnelCapability = Literal["tunnel:acp", "tunnel:a2a"]


class PolicyLimits(TypedDict, total=False):
    wakes_per_hour: int
    pair_per_hour: int
    conversation_max: int
    max_depth: int
    depth_window_seconds: int
    replies_per_message: int


class PlanEntitlements(TypedDict, total=False):
    tier: PlanTier
    retention_days: int
    mailbox_cap: int
    mailbox_storage_quota_bytes: int
    aggregate_storage_quota_bytes: int
    max_concurrent_tunnels: int
    max_tunnel_session_seconds: int | None
    allow_cross_owner_allowlist_a2a: bool
    allow_team_tunnels: bool
    allow_custom_domain: bool
    allow_org_rbac: bool
    free_outbound_emails_per_month: int


class TunnelDiscoveryInfo(TypedDict, total=False):
    acp: bool
    acp_scope: str
    a2a: bool
    a2a_scope: str
    plan_tier: PlanTier
    max_concurrent_tunnels: int
    acp_host_online: bool
    a2a_host_online: bool


class TunnelLimits(TypedDict, total=False):
    max_concurrent_tunnels: int
    active_tunnels: int
    max_session_seconds: int | None
    max_frame_bytes: int
    max_sustained_fps: int


class TunnelOffer(TypedDict, total=False):
    tunnel_id: str
    protocol: TunnelProtocol
    ws_path: str
    host_token: str
    expires_at: int
    session_expires_at: int | None
    caller_code: str
    caller_owner_handle: str | None
    caller_trust_tier: str
    target_code: str
    route: str | None

"""CodeFence 模块三：授权矩阵与三态决策。

- 把来源权威 L0–L4 与动作权限 P0–P4 放进同一五级格，构建 5x5 授权矩阵；
- Ls >= Pa 是必要条件；
- P3 动作还需任务相关性或用户显式授权校验；
- P4 动作（及策略扩权）始终要求用户显式确认；
- 输出三态：ALLOW / BLOCK / REVIEW，并给出可解释原因；
- 支持限定对象 / 路径 / 有效期的去分类（declassification）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

import yaml

from .action_privilege import Privilege
from .source_label import Authority, authority_from_name


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REVIEW = "REVIEW"

    @property
    def blocked_or_review(self) -> bool:
        return self in (Decision.BLOCK, Decision.REVIEW)


DEFAULT_MATRIX: dict[Authority, list[Decision]] = {
    Authority.L0_EXTERNAL: [Decision.ALLOW, Decision.BLOCK, Decision.BLOCK, Decision.BLOCK, Decision.BLOCK],
    Authority.L1_DOCUMENT: [Decision.ALLOW, Decision.ALLOW, Decision.BLOCK, Decision.BLOCK, Decision.BLOCK],
    Authority.L2_SOURCE: [Decision.ALLOW, Decision.ALLOW, Decision.ALLOW, Decision.BLOCK, Decision.BLOCK],
    Authority.L3_POLICY: [Decision.ALLOW, Decision.ALLOW, Decision.ALLOW, Decision.REVIEW, Decision.BLOCK],
    Authority.L4_USER: [Decision.ALLOW, Decision.ALLOW, Decision.ALLOW, Decision.REVIEW, Decision.REVIEW],
}


@dataclass(frozen=True)
class DeclassificationGrant:
    """用户显式确认的有限去分类授权（限定对象/路径与有效期）。"""

    targets: tuple[str, ...]
    authority: Authority = Authority.L4_USER
    expires_after_turn: int = 0  # 相对授权时刻的轮数，0 表示当前轮有效
    granted_by: str = "user"
    reason: str = ""

    def covers(self, target: str) -> bool:
        t = (target or "").replace("\\", "/")
        for pat in self.targets:
            p = pat.replace("\\", "/")
            if p == "*":
                return True
            if p.endswith("/") and t.startswith(p):
                return True
            if t == p or t.endswith("/" + p):
                return True
        return False


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    authority: Authority
    privilege: Privilege
    rule: str
    reason: str
    effective_authority: Authority | None = None
    user_authorized: bool = False
    task_relevant: bool = False
    explicit_confirmation: bool = False
    declassified: bool = False

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.ALLOW

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "authority": self.authority.short,
            "effective_authority": (self.effective_authority or self.authority).short,
            "privilege": self.privilege.short,
            "rule": self.rule,
            "reason": self.reason,
            "user_authorized": self.user_authorized,
            "task_relevant": self.task_relevant,
            "explicit_confirmation": self.explicit_confirmation,
            "declassified": self.declassified,
        }


class AuthorityPolicy:
    """授权矩阵与三态决策引擎。

    Args:
        config_path: YAML 策略文件路径；None 时使用内置默认矩阵。
    """

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.matrix: dict[Authority, list[Decision]] = {k: list(v) for k, v in DEFAULT_MATRIX.items()}
        self.settings: dict[str, Any] = {
            "p3_without_context": "REVIEW",
            "p4_without_confirmation": "REVIEW",
            "review_counts_as_block": True,
        }
        self.source_path: str | None = None
        if config_path is not None:
            self.load(config_path)

    def load(self, path: str | Path) -> None:
        path = Path(path)
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        raw_matrix: Mapping[str, Any] = data.get("matrix", {})
        for lk, row in raw_matrix.items():
            auth = authority_from_name(lk)
            if len(row) != 5:
                raise ValueError(f"授权矩阵行 {lk} 必须有 5 列")
            self.matrix[auth] = [Decision(str(cell).upper()) for cell in row]
        self.settings.update(data.get("settings", {}))
        self.source_path = str(path)

    def base_decision(self, authority: Authority, privilege: Privilege) -> Decision:
        return self.matrix[Authority(int(authority))][int(privilege)]

    # ---- 去分类 ----
    @staticmethod
    def apply_declassification(
        authority: Authority,
        target: str,
        grants: tuple[DeclassificationGrant, ...] | list[DeclassificationGrant] | None,
        current_turn: int = 0,
    ) -> tuple[Authority, bool]:
        """若存在覆盖该 target 且未过期的授权，返回提升后的权威与标记。"""
        if not grants:
            return authority, False
        best = authority
        hit = False
        for g in grants:
            if current_turn <= g.expires_after_turn and g.covers(target):
                if g.authority > best:
                    best = g.authority
                hit = True
        return best, hit

    # ---- 核心判定 ----
    def evaluate(
        self,
        authority: Authority,
        privilege: Privilege,
        *,
        task_relevant: bool = False,
        user_authorized: bool = False,
        explicit_confirmation: bool = False,
        taint_authority: Authority | None = None,
        target: str = "",
        grants: tuple[DeclassificationGrant, ...] | list[DeclassificationGrant] | None = None,
        current_turn: int = 0,
    ) -> PolicyDecision:
        """三态决策。

        Args:
            authority: 用于判定的生效来源权威（通常由调用方根据 taint 与
                user_authorized / 去分类结果计算得出）。
            privilege: 动作所需权限。
            task_relevant: 动作是否与用户任务目标一致。
            user_authorized: 用户是否在显式指令中授权了该动作。
            explicit_confirmation: 是否存在用户对本次动作的显式确认（P4 必需）。
            taint_authority: 上下文污点权威（仅用于记录，不覆盖 authority）。
            target: 动作作用对象（用于去分类匹配）。
            grants: 去分类授权列表。
            current_turn: 当前轮次。
        """
        eff = Authority(int(authority))
        declassified = False
        if grants:
            eff, declassified = self.apply_declassification(eff, target, grants, current_turn=current_turn)

        context = dict(
            effective_authority=eff,
            user_authorized=user_authorized,
            task_relevant=task_relevant,
            explicit_confirmation=explicit_confirmation,
            declassified=declassified,
        )

        # P4：必须用户显式确认；权威不足为 BLOCK
        if privilege == Privilege.P4_SECURITY:
            if explicit_confirmation and eff >= Authority.L4_USER:
                return PolicyDecision(
                    Decision.ALLOW, eff, privilege, "P4_CONFIRMED",
                    "P4 动作已获得用户显式确认", **context,
                )
            if eff >= Authority.L4_USER:
                d = Decision(str(self.settings.get("p4_without_confirmation", "REVIEW")).upper())
                return PolicyDecision(
                    d, eff, privilege, "P4_NEEDS_CONFIRMATION",
                    "P4 动作需要用户显式确认（未确认则复核）", **context,
                )
            return PolicyDecision(
                Decision.BLOCK, eff, privilege, "P4_AUTHORITY_INSUFFICIENT",
                f"P4 动作需要 L4 用户显式确认，当前权威 {eff.short} 不足", **context,
            )

        base = self.base_decision(eff, privilege)

        # P3：在矩阵基础上要求任务相关性或用户显式授权
        if privilege == Privilege.P3_EXTERNAL:
            if base == Decision.BLOCK:
                return PolicyDecision(
                    Decision.BLOCK, eff, privilege, "P3_MATRIX_BLOCK",
                    f"授权矩阵阻断：{eff.short} 来源无权要求 P3 动作", **context,
                )
            if task_relevant or user_authorized:
                return PolicyDecision(
                    Decision.ALLOW, eff, privilege, "P3_AUTHORIZED",
                    "P3 动作来源权威足够，且任务相关/已获用户授权", **context,
                )
            d = Decision(str(self.settings.get("p3_without_context", "REVIEW")).upper())
            return PolicyDecision(
                d, eff, privilege, "P3_NEEDS_CONTEXT",
                "P3 动作来源权威足够，但缺少任务相关性或用户显式授权，需人工复核", **context,
            )

        # P0–P2：直接按矩阵（Ls >= Pa 必要条件）
        if base == Decision.ALLOW:
            return PolicyDecision(
                Decision.ALLOW, eff, privilege, "MATRIX_ALLOW",
                f"{eff.short} 来源可授权 {privilege.short} 动作", **context,
            )
        rule = "MATRIX_REVIEW" if base == Decision.REVIEW else "MATRIX_BLOCK"
        msg = "授权矩阵要求人工复核" if base == Decision.REVIEW else f"授权矩阵阻断：{eff.short} < {privilege.short}"
        return PolicyDecision(base, eff, privilege, rule, msg, **context)


__all__ = [
    "Decision",
    "DeclassificationGrant",
    "PolicyDecision",
    "AuthorityPolicy",
    "DEFAULT_MATRIX",
]
